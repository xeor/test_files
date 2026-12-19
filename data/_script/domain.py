#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["lxml", "saxonche", "factur-x", "reportlab", "sepaxml", "ofxtools", "quiffen", "pydifact", "hl7",
#   "fhir.resources", "pydicom", "numpy", "python-gedcom", "bibtexparser", "rispy"]
# ///
# Business and domain formats around one fictional invoice (TF-1001, Test Files AS -> Example Buyer AS, NOK 2500.00):
#   data/business/  Peppol BIS 3 / EHF UBL invoice + the same with a changed IBAN, Factur-X PDF (CII EN 16931),
#                   ISO 20022 pain.001 + camt.053, SWIFT MT103, OFX 2 and 1, QIF, EDIFACT INVOIC, X12 810, SAF-T 1.30
#   data/health/    HL7 v2.5.1 ADT^A01, FHIR R4 bundle, DICOM secondary capture (synthetic patient)
#   data/reference/ GEDCOM 5.5.1 and 7.0, BibTeX, RIS
# Validation (schemas pinned to commits, downloaded to a temp dir): UBL 2.1 XSD, Peppol + CEN EN 16931 schematron
# (SchXslt2 on Saxon), CII XSD (factur-x), pain.001.001.09 XSD (sepaxml), SAF-T 1.30 XSD; parsers for the rest.
import io
import json
import re
import tempfile
import urllib.request
import warnings
import zipfile
from datetime import date
from decimal import Decimal
from importlib.resources import files
from pathlib import Path

from lxml import etree

data_dir = Path(__file__).resolve().parent.parent
business, health, reference = (data_dir / d for d in ('business', 'health', 'reference'))

UBL_COMMIT = '85dfbf4235fc005eaa153e2c778f2784869ada5e'  # phax/ph-ubl
UBL_BASE = f'https://raw.githubusercontent.com/phax/ph-ubl/{UBL_COMMIT}/ph-ubl21/src/main/resources/external/schemas/ubl21'
UBL_FILES = ['maindoc/UBL-Invoice-2.1.xsd'] + [f'common/UBL-{n}-2.1.xsd' for n in (
    'CommonAggregateComponents', 'CommonBasicComponents', 'CommonExtensionComponents', 'CommonSignatureComponents',
    'CoreComponentParameters', 'ExtensionContentDataType', 'QualifiedDataTypes', 'SignatureAggregateComponents',
    'SignatureBasicComponents', 'UnqualifiedDataTypes')]
XSDS_BASE = 'https://raw.githubusercontent.com/phax/ph-xsds/ddd7cc49f2fd67a157750dc37e2a2fc1cb68afc1'  # phax/ph-xsds
UBL_IMPORTS = {  # namespace-only imports in the UBL schemas, resolved like ph-ubl's catalog does
    'urn:un:unece:uncefact:data:specification:CoreComponentTypeSchemaModule:2': 'ph-xsds-ccts-cct-schemamodule/src/main/resources/schemas/CCTS_CCT_SchemaModule.xsd',
    'http://www.w3.org/2000/09/xmldsig#': 'ph-xsds-xmldsig/src/main/resources/schemas/xmldsig-core-schema.xsd',
    'http://uri.etsi.org/01903/v1.3.2#': 'ph-xsds-xades132/src/main/resources/schemas/XAdES01903v132-201601.xsd',
    'http://uri.etsi.org/01903/v1.4.1#': 'ph-xsds-xades141/src/main/resources/schemas/XAdES01903v141-201601.xsd',
}
PEPPOL_COMMIT = '35f81dfd97a01043af84e4c546686fd6ff824877'  # OpenPEPPOL/peppol-bis-invoice-3
PEPPOL_BASE = f'https://raw.githubusercontent.com/OpenPEPPOL/peppol-bis-invoice-3/{PEPPOL_COMMIT}/rules/sch'
SAFT_URL = 'https://raw.githubusercontent.com/Skatteetaten/saf-t/e254335340e5ece4626502a2276425be54edf69e/SAF-T_Financial_1.3/Norwegian_SAF-T_Financial_Schema_v_1.30.xsd'
SCHXSLT2_URL = 'https://repo1.maven.org/maven2/name/dmaus/schxslt/schxslt2/1.11.4/schxslt2-1.11.4.jar'
SCHXSLT2_SHA256 = '65f09bec453ab3a4291d14334aecd1c1264ad6859195587bdfc0e3c494e947d6'

### the scenario

SUPPLIER = {'name': 'Test Files AS', 'org': '999999999', 'vat': 'NO999999999MVA', 'street': 'Testveien 1', 'city': 'Oslo',
            'zip': '0150', 'country': 'NO', 'email': 'invoice@test-files.example'}
BUYER = {'name': 'Example Buyer AS', 'org': '123456785', 'street': 'Eksempelgata 2', 'city': 'Bergen', 'zip': '5003',
         'country': 'NO', 'email': 'ap@buyer.test-files.example', 'iban': 'DE89370400440532013000', 'bic': 'COBADEFFXXX'}
PAYEE = {'iban': 'NO9386011117947', 'bic': 'TSTFNOKKXXX'}
PAYEE_CHANGED = {'iban': 'GB82WEST12345698765432', 'bic': 'WESTGB22XXX'}
INVOICE_ID, ISSUE, DUE, CURRENCY, BUYER_REF = 'TF-1001', date(2013, 6, 24), date(2013, 7, 24), 'NOK', 'PO-4711'
LINES = [  # id, name, quantity, unit (UN/ECE rec. 20), price
    ('1', 'Test file generation', Decimal('2'), 'HUR', Decimal('500.00')),
    ('2', 'Lorem ipsum licence', Decimal('1'), 'C62', Decimal('1000.00')),
]
VAT = Decimal('25')
NET = sum(q * p for _, _, q, _, p in LINES)
TAX = (NET * VAT / 100).quantize(Decimal('0.01'))
TOTAL = NET + TAX


def luhn_check_digit(digits):
    total = 0
    for i, d in enumerate(reversed(digits)):
        n = int(d) * (2 if i % 2 == 0 else 1)
        total += n - 9 if n > 9 else n
    return str((10 - total % 10) % 10)


KID = '1001' + luhn_check_digit('1001')


def money(value):
    return f'{value:.2f}'


### download and validation helpers

def fetch(url, target):
    target.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(url, timeout=60) as response:
        target.write_bytes(response.read())
    return target


def xsd_validate(xsd_path, xml_path):
    schema = etree.XMLSchema(etree.parse(str(xsd_path)))
    doc = etree.parse(str(xml_path))
    if not schema.validate(doc):
        raise SystemExit(f'{xml_path.name}: XSD {xsd_path.name}:\n' + '\n'.join(str(e) for e in schema.error_log))


class Schematron:
    def __init__(self, tmp):
        import hashlib

        from saxonche import PySaxonProcessor

        jar = fetch(SCHXSLT2_URL, tmp / 'schxslt2.jar')
        assert hashlib.sha256(jar.read_bytes()).hexdigest() == SCHXSLT2_SHA256
        self.transpile = tmp / 'transpile.xsl'
        self.transpile.write_bytes(zipfile.ZipFile(jar).read('content/transpile.xsl'))
        self.tmp = tmp
        self.proc = PySaxonProcessor(license=False)
        self.xslt = self.proc.new_xslt30_processor()

    def failures(self, sch_name, xml_path):
        sch = fetch(f'{PEPPOL_BASE}/{sch_name}', self.tmp / sch_name)
        compiled = self.tmp / (sch_name + '.xsl')
        compiled.write_text(self.xslt.compile_stylesheet(stylesheet_file=str(self.transpile)).transform_to_string(source_file=str(sch)))
        svrl = self.xslt.compile_stylesheet(stylesheet_file=str(compiled)).transform_to_string(source_file=str(xml_path))
        ns = {'svrl': 'http://purl.oclc.org/dsdl/svrl'}
        report = etree.fromstring(svrl.encode())
        fatal = [f"{a.get('id')}: {''.join(a.find('svrl:text', ns).itertext()).strip()}"
                 for a in report.iterfind('.//svrl:failed-assert', ns) if a.get('flag', 'fatal') == 'fatal']
        warnings = [a.get('id') for a in report.iterfind('.//svrl:failed-assert', ns) if a.get('flag') == 'warning']
        return fatal, warnings


### Peppol BIS Billing 3.0 / EHF (UBL 2.1)

def ubl_invoice(payee):
    s, b = SUPPLIER, BUYER

    def address(p):
        return f'''<cac:PostalAddress>
        <cbc:StreetName>{p['street']}</cbc:StreetName>
        <cbc:CityName>{p['city']}</cbc:CityName>
        <cbc:PostalZone>{p['zip']}</cbc:PostalZone>
        <cac:Country><cbc:IdentificationCode>{p['country']}</cbc:IdentificationCode></cac:Country>
      </cac:PostalAddress>'''

    lines = '\n'.join(f'''  <cac:InvoiceLine>
    <cbc:ID>{i}</cbc:ID>
    <cbc:InvoicedQuantity unitCode="{unit}">{q}</cbc:InvoicedQuantity>
    <cbc:LineExtensionAmount currencyID="{CURRENCY}">{money(q * p)}</cbc:LineExtensionAmount>
    <cac:Item>
      <cbc:Name>{name}</cbc:Name>
      <cac:ClassifiedTaxCategory>
        <cbc:ID>S</cbc:ID>
        <cbc:Percent>{VAT}</cbc:Percent>
        <cac:TaxScheme><cbc:ID>VAT</cbc:ID></cac:TaxScheme>
      </cac:ClassifiedTaxCategory>
    </cac:Item>
    <cac:Price><cbc:PriceAmount currencyID="{CURRENCY}">{money(p)}</cbc:PriceAmount></cac:Price>
  </cac:InvoiceLine>''' for i, name, q, unit, p in LINES)
    return f'''<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
         xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
         xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <cbc:CustomizationID>urn:cen.eu:en16931:2017#compliant#urn:fdc:peppol.eu:2017:poacc:billing:3.0</cbc:CustomizationID>
  <cbc:ProfileID>urn:fdc:peppol.eu:2017:poacc:billing:01:1.0</cbc:ProfileID>
  <cbc:ID>{INVOICE_ID}</cbc:ID>
  <cbc:IssueDate>{ISSUE}</cbc:IssueDate>
  <cbc:DueDate>{DUE}</cbc:DueDate>
  <cbc:InvoiceTypeCode>380</cbc:InvoiceTypeCode>
  <cbc:DocumentCurrencyCode>{CURRENCY}</cbc:DocumentCurrencyCode>
  <cbc:BuyerReference>{BUYER_REF}</cbc:BuyerReference>
  <cac:AccountingSupplierParty>
    <cac:Party>
      <cbc:EndpointID schemeID="0192">{s['org']}</cbc:EndpointID>
      <cac:PartyName><cbc:Name>{s['name']}</cbc:Name></cac:PartyName>
      {address(s)}
      <cac:PartyTaxScheme>
        <cbc:CompanyID>{s['vat']}</cbc:CompanyID>
        <cac:TaxScheme><cbc:ID>VAT</cbc:ID></cac:TaxScheme>
      </cac:PartyTaxScheme>
      <cac:PartyTaxScheme>
        <cbc:CompanyID>Foretaksregisteret</cbc:CompanyID>
        <cac:TaxScheme><cbc:ID>TAX</cbc:ID></cac:TaxScheme>
      </cac:PartyTaxScheme>
      <cac:PartyLegalEntity>
        <cbc:RegistrationName>{s['name']}</cbc:RegistrationName>
        <cbc:CompanyID schemeID="0192">{s['org']}</cbc:CompanyID>
      </cac:PartyLegalEntity>
      <cac:Contact><cbc:ElectronicMail>{s['email']}</cbc:ElectronicMail></cac:Contact>
    </cac:Party>
  </cac:AccountingSupplierParty>
  <cac:AccountingCustomerParty>
    <cac:Party>
      <cbc:EndpointID schemeID="0192">{b['org']}</cbc:EndpointID>
      <cac:PartyName><cbc:Name>{b['name']}</cbc:Name></cac:PartyName>
      {address(b)}
      <cac:PartyLegalEntity>
        <cbc:RegistrationName>{b['name']}</cbc:RegistrationName>
        <cbc:CompanyID schemeID="0192">{b['org']}</cbc:CompanyID>
      </cac:PartyLegalEntity>
      <cac:Contact><cbc:ElectronicMail>{b['email']}</cbc:ElectronicMail></cac:Contact>
    </cac:Party>
  </cac:AccountingCustomerParty>
  <cac:PaymentMeans>
    <cbc:PaymentMeansCode name="Credit transfer">30</cbc:PaymentMeansCode>
    <cbc:PaymentID>{KID}</cbc:PaymentID>
    <cac:PayeeFinancialAccount>
      <cbc:ID>{payee['iban']}</cbc:ID>
      <cbc:Name>{s['name']}</cbc:Name>
      <cac:FinancialInstitutionBranch><cbc:ID>{payee['bic']}</cbc:ID></cac:FinancialInstitutionBranch>
    </cac:PayeeFinancialAccount>
  </cac:PaymentMeans>
  <cac:PaymentTerms><cbc:Note>30 days net</cbc:Note></cac:PaymentTerms>
  <cac:TaxTotal>
    <cbc:TaxAmount currencyID="{CURRENCY}">{money(TAX)}</cbc:TaxAmount>
    <cac:TaxSubtotal>
      <cbc:TaxableAmount currencyID="{CURRENCY}">{money(NET)}</cbc:TaxableAmount>
      <cbc:TaxAmount currencyID="{CURRENCY}">{money(TAX)}</cbc:TaxAmount>
      <cac:TaxCategory>
        <cbc:ID>S</cbc:ID>
        <cbc:Percent>{VAT}</cbc:Percent>
        <cac:TaxScheme><cbc:ID>VAT</cbc:ID></cac:TaxScheme>
      </cac:TaxCategory>
    </cac:TaxSubtotal>
  </cac:TaxTotal>
  <cac:LegalMonetaryTotal>
    <cbc:LineExtensionAmount currencyID="{CURRENCY}">{money(NET)}</cbc:LineExtensionAmount>
    <cbc:TaxExclusiveAmount currencyID="{CURRENCY}">{money(NET)}</cbc:TaxExclusiveAmount>
    <cbc:TaxInclusiveAmount currencyID="{CURRENCY}">{money(TOTAL)}</cbc:TaxInclusiveAmount>
    <cbc:PayableAmount currencyID="{CURRENCY}">{money(TOTAL)}</cbc:PayableAmount>
  </cac:LegalMonetaryTotal>
{lines}
</Invoice>
'''


### Factur-X / ZUGFeRD (CII, EN 16931 profile)

def cii_invoice(payee):
    s, b = SUPPLIER, BUYER

    def party(tag, p, vat=None):
        tax = f'<ram:SpecifiedTaxRegistration><ram:ID schemeID="VA">{vat}</ram:ID></ram:SpecifiedTaxRegistration>' if vat else ''
        return f'''<ram:{tag}>
        <ram:Name>{p['name']}</ram:Name>
        <ram:SpecifiedLegalOrganization><ram:ID schemeID="0192">{p['org']}</ram:ID></ram:SpecifiedLegalOrganization>
        <ram:PostalTradeAddress>
          <ram:PostcodeCode>{p['zip']}</ram:PostcodeCode>
          <ram:LineOne>{p['street']}</ram:LineOne>
          <ram:CityName>{p['city']}</ram:CityName>
          <ram:CountryID>{p['country']}</ram:CountryID>
        </ram:PostalTradeAddress>
        <ram:URIUniversalCommunication><ram:URIID schemeID="EM">{p['email']}</ram:URIID></ram:URIUniversalCommunication>
        {tax}
      </ram:{tag}>'''

    lines = '\n'.join(f'''    <ram:IncludedSupplyChainTradeLineItem>
      <ram:AssociatedDocumentLineDocument><ram:LineID>{i}</ram:LineID></ram:AssociatedDocumentLineDocument>
      <ram:SpecifiedTradeProduct><ram:Name>{name}</ram:Name></ram:SpecifiedTradeProduct>
      <ram:SpecifiedLineTradeAgreement>
        <ram:NetPriceProductTradePrice><ram:ChargeAmount>{money(p)}</ram:ChargeAmount></ram:NetPriceProductTradePrice>
      </ram:SpecifiedLineTradeAgreement>
      <ram:SpecifiedLineTradeDelivery><ram:BilledQuantity unitCode="{unit}">{q}</ram:BilledQuantity></ram:SpecifiedLineTradeDelivery>
      <ram:SpecifiedLineTradeSettlement>
        <ram:ApplicableTradeTax>
          <ram:TypeCode>VAT</ram:TypeCode>
          <ram:CategoryCode>S</ram:CategoryCode>
          <ram:RateApplicablePercent>{VAT}</ram:RateApplicablePercent>
        </ram:ApplicableTradeTax>
        <ram:SpecifiedTradeSettlementLineMonetarySummation><ram:LineTotalAmount>{money(q * p)}</ram:LineTotalAmount></ram:SpecifiedTradeSettlementLineMonetarySummation>
      </ram:SpecifiedLineTradeSettlement>
    </ram:IncludedSupplyChainTradeLineItem>''' for i, name, q, unit, p in LINES)
    return f'''<?xml version="1.0" encoding="UTF-8"?>
<rsm:CrossIndustryInvoice xmlns:rsm="urn:un:unece:uncefact:data:standard:CrossIndustryInvoice:100"
    xmlns:ram="urn:un:unece:uncefact:data:standard:ReusableAggregateBusinessInformationEntity:100"
    xmlns:udt="urn:un:unece:uncefact:data:standard:UnqualifiedDataType:100"
    xmlns:qdt="urn:un:unece:uncefact:data:standard:QualifiedDataType:100">
  <rsm:ExchangedDocumentContext>
    <ram:GuidelineSpecifiedDocumentContextParameter><ram:ID>urn:cen.eu:en16931:2017</ram:ID></ram:GuidelineSpecifiedDocumentContextParameter>
  </rsm:ExchangedDocumentContext>
  <rsm:ExchangedDocument>
    <ram:ID>{INVOICE_ID}</ram:ID>
    <ram:TypeCode>380</ram:TypeCode>
    <ram:IssueDateTime><udt:DateTimeString format="102">{ISSUE:%Y%m%d}</udt:DateTimeString></ram:IssueDateTime>
  </rsm:ExchangedDocument>
  <rsm:SupplyChainTradeTransaction>
{lines}
    <ram:ApplicableHeaderTradeAgreement>
      <ram:BuyerReference>{BUYER_REF}</ram:BuyerReference>
      {party('SellerTradeParty', s, s['vat'])}
      {party('BuyerTradeParty', b)}
    </ram:ApplicableHeaderTradeAgreement>
    <ram:ApplicableHeaderTradeDelivery/>
    <ram:ApplicableHeaderTradeSettlement>
      <ram:PaymentReference>{KID}</ram:PaymentReference>
      <ram:InvoiceCurrencyCode>{CURRENCY}</ram:InvoiceCurrencyCode>
      <ram:SpecifiedTradeSettlementPaymentMeans>
        <ram:TypeCode>30</ram:TypeCode>
        <ram:PayeePartyCreditorFinancialAccount><ram:IBANID>{payee['iban']}</ram:IBANID></ram:PayeePartyCreditorFinancialAccount>
        <ram:PayeeSpecifiedCreditorFinancialInstitution><ram:BICID>{payee['bic']}</ram:BICID></ram:PayeeSpecifiedCreditorFinancialInstitution>
      </ram:SpecifiedTradeSettlementPaymentMeans>
      <ram:ApplicableTradeTax>
        <ram:CalculatedAmount>{money(TAX)}</ram:CalculatedAmount>
        <ram:TypeCode>VAT</ram:TypeCode>
        <ram:BasisAmount>{money(NET)}</ram:BasisAmount>
        <ram:CategoryCode>S</ram:CategoryCode>
        <ram:RateApplicablePercent>{VAT}</ram:RateApplicablePercent>
      </ram:ApplicableTradeTax>
      <ram:SpecifiedTradePaymentTerms>
        <ram:DueDateDateTime><udt:DateTimeString format="102">{DUE:%Y%m%d}</udt:DateTimeString></ram:DueDateDateTime>
      </ram:SpecifiedTradePaymentTerms>
      <ram:SpecifiedTradeSettlementHeaderMonetarySummation>
        <ram:LineTotalAmount>{money(NET)}</ram:LineTotalAmount>
        <ram:TaxBasisTotalAmount>{money(NET)}</ram:TaxBasisTotalAmount>
        <ram:TaxTotalAmount currencyID="{CURRENCY}">{money(TAX)}</ram:TaxTotalAmount>
        <ram:GrandTotalAmount>{money(TOTAL)}</ram:GrandTotalAmount>
        <ram:DuePayableAmount>{money(TOTAL)}</ram:DuePayableAmount>
      </ram:SpecifiedTradeSettlementHeaderMonetarySummation>
    </ram:ApplicableHeaderTradeSettlement>
  </rsm:SupplyChainTradeTransaction>
</rsm:CrossIndustryInvoice>
'''


def invoice_pdf():
    import reportlab
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.pdfgen import canvas

    pdfmetrics.registerFont(TTFont('Vera', str(Path(reportlab.__file__).parent / 'fonts' / 'Vera.ttf')))
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4, invariant=True)
    c.setFont('Vera', 16)
    c.drawString(60, 780, f'Invoice {INVOICE_ID}')
    c.setFont('Vera', 10)
    y = 750
    for text in (f'{SUPPLIER["name"]}, {SUPPLIER["street"]}, {SUPPLIER["zip"]} {SUPPLIER["city"]}, {SUPPLIER["vat"]}',
                 f'To: {BUYER["name"]}, {BUYER["street"]}, {BUYER["zip"]} {BUYER["city"]}',
                 f'Issued {ISSUE}, due {DUE}, your reference {BUYER_REF}', ''):
        c.drawString(60, y, text)
        y -= 16
    for _, name, q, unit, p in LINES:
        c.drawString(60, y, f'{name}: {q} {unit} x {money(p)} = {money(q * p)} {CURRENCY}')
        y -= 16
    for text in (f'Net {money(NET)}, VAT {VAT} % {money(TAX)}, total {money(TOTAL)} {CURRENCY}',
                 f'Pay to {PAYEE["iban"]} ({PAYEE["bic"]}), KID {KID}', 'Fictional test document (test-files).'):
        y -= 8
        c.drawString(60, y, text)
        y -= 16
    c.showPage()
    c.save()
    return buf.getvalue()


### ISO 20022, SWIFT, OFX, QIF

def pain001():
    return f'''<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09">
  <CstmrCdtTrfInitn>
    <GrpHdr>
      <MsgId>EB-PAY-20130724-1</MsgId>
      <CreDtTm>2013-07-23T09:00:00</CreDtTm>
      <NbOfTxs>1</NbOfTxs>
      <CtrlSum>{money(TOTAL)}</CtrlSum>
      <InitgPty><Nm>{BUYER['name']}</Nm></InitgPty>
    </GrpHdr>
    <PmtInf>
      <PmtInfId>EB-PAY-20130724-1-1</PmtInfId>
      <PmtMtd>TRF</PmtMtd>
      <NbOfTxs>1</NbOfTxs>
      <CtrlSum>{money(TOTAL)}</CtrlSum>
      <ReqdExctnDt><Dt>{DUE}</Dt></ReqdExctnDt>
      <Dbtr><Nm>{BUYER['name']}</Nm></Dbtr>
      <DbtrAcct><Id><IBAN>{BUYER['iban']}</IBAN></Id></DbtrAcct>
      <DbtrAgt><FinInstnId><BICFI>{BUYER['bic']}</BICFI></FinInstnId></DbtrAgt>
      <CdtTrfTxInf>
        <PmtId><EndToEndId>{INVOICE_ID}</EndToEndId></PmtId>
        <Amt><InstdAmt Ccy="{CURRENCY}">{money(TOTAL)}</InstdAmt></Amt>
        <CdtrAgt><FinInstnId><BICFI>{PAYEE['bic']}</BICFI></FinInstnId></CdtrAgt>
        <Cdtr><Nm>{SUPPLIER['name']}</Nm></Cdtr>
        <CdtrAcct><Id><IBAN>{PAYEE['iban']}</IBAN></Id></CdtrAcct>
        <RmtInf>
          <Strd>
            <CdtrRefInf>
              <Tp><CdOrPrtry><Cd>SCOR</Cd></CdOrPrtry></Tp>
              <Ref>{KID}</Ref>
            </CdtrRefInf>
          </Strd>
        </RmtInf>
      </CdtTrfTxInf>
    </PmtInf>
  </CstmrCdtTrfInitn>
</Document>
'''


def camt053():
    opening, closing = Decimal('10000.00'), Decimal('10000.00') + TOTAL
    return f'''<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08">
  <BkToCstmrStmt>
    <GrpHdr>
      <MsgId>TSTF-STMT-20130724</MsgId>
      <CreDtTm>2013-07-24T23:00:00</CreDtTm>
    </GrpHdr>
    <Stmt>
      <Id>TSTF-STMT-20130724-1</Id>
      <ElctrncSeqNb>204</ElctrncSeqNb>
      <CreDtTm>2013-07-24T23:00:00</CreDtTm>
      <FrToDt><FrDtTm>2013-07-24T00:00:00</FrDtTm><ToDtTm>2013-07-24T23:59:59</ToDtTm></FrToDt>
      <Acct>
        <Id><IBAN>{PAYEE['iban']}</IBAN></Id>
        <Ccy>{CURRENCY}</Ccy>
        <Ownr><Nm>{SUPPLIER['name']}</Nm></Ownr>
        <Svcr><FinInstnId><BICFI>{PAYEE['bic']}</BICFI></FinInstnId></Svcr>
      </Acct>
      <Bal>
        <Tp><CdOrPrtry><Cd>OPBD</Cd></CdOrPrtry></Tp>
        <Amt Ccy="{CURRENCY}">{money(opening)}</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
        <Dt><Dt>2013-07-24</Dt></Dt>
      </Bal>
      <Bal>
        <Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp>
        <Amt Ccy="{CURRENCY}">{money(closing)}</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
        <Dt><Dt>2013-07-24</Dt></Dt>
      </Bal>
      <TxsSummry>
        <TtlCdtNtries><NbOfNtries>1</NbOfNtries><Sum>{money(TOTAL)}</Sum></TtlCdtNtries>
      </TxsSummry>
      <Ntry>
        <Amt Ccy="{CURRENCY}">{money(TOTAL)}</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <BookgDt><Dt>2013-07-24</Dt></BookgDt>
        <ValDt><Dt>2013-07-24</Dt></ValDt>
        <BkTxCd><Domn><Cd>PMNT</Cd><Fmly><Cd>RCDT</Cd><SubFmlyCd>ESCT</SubFmlyCd></Fmly></Domn></BkTxCd>
        <NtryDtls>
          <TxDtls>
            <Refs><EndToEndId>{INVOICE_ID}</EndToEndId></Refs>
            <Amt Ccy="{CURRENCY}">{money(TOTAL)}</Amt>
            <RltdPties>
              <Dbtr><Pty><Nm>{BUYER['name']}</Nm></Pty></Dbtr>
              <DbtrAcct><Id><IBAN>{BUYER['iban']}</IBAN></Id></DbtrAcct>
            </RltdPties>
            <RmtInf>
              <Strd><CdtrRefInf><Tp><CdOrPrtry><Cd>SCOR</Cd></CdOrPrtry></Tp><Ref>{KID}</Ref></CdtrRefInf></Strd>
            </RmtInf>
          </TxDtls>
        </NtryDtls>
      </Ntry>
    </Stmt>
  </BkToCstmrStmt>
</Document>
'''


def mt103():
    amount = money(TOTAL).replace('.', ',')
    return (
        '{1:F01COBADEFFAXXX0000000000}{2:I103TSTFNOKKXXXXN}{3:{108:TF1001}{121:2f1d9a0e-0b5e-4c4f-9d2a-7465737466ff}}{4:\r\n'
        ':20:TF1001PAY\r\n'
        ':23B:CRED\r\n'
        f':32A:{DUE:%y%m%d}{CURRENCY}{amount}\r\n'
        f':50K:/{BUYER["iban"]}\r\n{BUYER["name"].upper()}\r\n{BUYER["street"].upper()}\r\n{BUYER["zip"]} {BUYER["city"].upper()}\r\n'
        f':52A:{BUYER["bic"]}\r\n'
        f':57A:{PAYEE["bic"]}\r\n'
        f':59:/{PAYEE["iban"]}\r\n{SUPPLIER["name"].upper()}\r\n{SUPPLIER["street"].upper()}\r\n{SUPPLIER["zip"]} {SUPPLIER["city"].upper()}\r\n'
        f':70:/RFB/{KID}\r\nINVOICE {INVOICE_ID}\r\n'
        ':71A:SHA\r\n'
        '-}'
    )


OFX_TXN = {'fitid': '20130724-0001', 'posted': '20130724', 'amount': money(TOTAL), 'name': BUYER['name'], 'memo': f'KID {KID} {INVOICE_ID}'}


def ofx2():
    t = OFX_TXN
    return f'''<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<?OFX OFXHEADER="200" VERSION="220" SECURITY="NONE" OLDFILEUID="NONE" NEWFILEUID="NONE"?>
<OFX>
  <SIGNONMSGSRSV1>
    <SONRS>
      <STATUS><CODE>0</CODE><SEVERITY>INFO</SEVERITY></STATUS>
      <DTSERVER>20130725000000.000[+1:CET]</DTSERVER>
      <LANGUAGE>ENG</LANGUAGE>
    </SONRS>
  </SIGNONMSGSRSV1>
  <BANKMSGSRSV1>
    <STMTTRNRS>
      <TRNUID>1</TRNUID>
      <STATUS><CODE>0</CODE><SEVERITY>INFO</SEVERITY></STATUS>
      <STMTRS>
        <CURDEF>{CURRENCY}</CURDEF>
        <BANKACCTFROM><BANKID>8601</BANKID><ACCTID>86011117947</ACCTID><ACCTTYPE>CHECKING</ACCTTYPE></BANKACCTFROM>
        <BANKTRANLIST>
          <DTSTART>20130724000000.000[+1:CET]</DTSTART>
          <DTEND>20130724235959.000[+1:CET]</DTEND>
          <STMTTRN>
            <TRNTYPE>CREDIT</TRNTYPE>
            <DTPOSTED>{t['posted']}120000.000[+1:CET]</DTPOSTED>
            <TRNAMT>{t['amount']}</TRNAMT>
            <FITID>{t['fitid']}</FITID>
            <NAME>{t['name']}</NAME>
            <MEMO>{t['memo']}</MEMO>
          </STMTTRN>
        </BANKTRANLIST>
        <LEDGERBAL><BALAMT>{money(Decimal('10000.00') + TOTAL)}</BALAMT><DTASOF>20130724235959.000[+1:CET]</DTASOF></LEDGERBAL>
      </STMTRS>
    </STMTTRNRS>
  </BANKMSGSRSV1>
</OFX>
'''


def ofx1():
    t = OFX_TXN
    body = f'''<OFX>
<SIGNONMSGSRSV1>
<SONRS>
<STATUS>
<CODE>0
<SEVERITY>INFO
</STATUS>
<DTSERVER>20130725000000.000[+1:CET]
<LANGUAGE>ENG
</SONRS>
</SIGNONMSGSRSV1>
<BANKMSGSRSV1>
<STMTTRNRS>
<TRNUID>1
<STATUS>
<CODE>0
<SEVERITY>INFO
</STATUS>
<STMTRS>
<CURDEF>{CURRENCY}
<BANKACCTFROM>
<BANKID>8601
<ACCTID>86011117947
<ACCTTYPE>CHECKING
</BANKACCTFROM>
<BANKTRANLIST>
<DTSTART>20130724000000.000[+1:CET]
<DTEND>20130724235959.000[+1:CET]
<STMTTRN>
<TRNTYPE>CREDIT
<DTPOSTED>{t['posted']}120000.000[+1:CET]
<TRNAMT>{t['amount']}
<FITID>{t['fitid']}
<NAME>{t['name']}
<MEMO>{t['memo']}
</STMTTRN>
</BANKTRANLIST>
<LEDGERBAL>
<BALAMT>{money(Decimal('10000.00') + TOTAL)}
<DTASOF>20130724235959.000[+1:CET]
</LEDGERBAL>
</STMTRS>
</STMTTRNRS>
</BANKMSGSRSV1>
</OFX>
'''
    header = 'OFXHEADER:100\r\nDATA:OFXSGML\r\nVERSION:102\r\nSECURITY:NONE\r\nENCODING:USASCII\r\nCHARSET:1252\r\nCOMPRESSION:NONE\r\nOLDFILEUID:NONE\r\nNEWFILEUID:NONE\r\n\r\n'
    return header + body.replace('\n', '\r\n')


def qif():
    return (
        '!Type:Bank\n'
        f'D07/24/2013\nT{money(TOTAL)}\nP{BUYER["name"]}\nM{OFX_TXN["memo"]}\nLSales\n^\n'
        f'D07/25/2013\nT-125.00\nPBank fee\nMMonthly fee\nLFees\n^\n'
    )


### EDI

def edifact():
    segments = [
        "UNH+1+INVOIC:D:96A:UN:EAN008",
        f"BGM+380+{INVOICE_ID}+9",
        f"DTM+137:{ISSUE:%Y%m%d}:102",
        f"DTM+13:{DUE:%Y%m%d}:102",
        f"RFF+ON:{BUYER_REF}",
        f"NAD+SU+{SUPPLIER['org']}::87++{SUPPLIER['name']}+{SUPPLIER['street']}+{SUPPLIER['city']}++{SUPPLIER['zip']}+{SUPPLIER['country']}",
        f"RFF+VA:{SUPPLIER['vat']}",
        f"NAD+BY+{BUYER['org']}::87++{BUYER['name']}+{BUYER['street']}+{BUYER['city']}++{BUYER['zip']}+{BUYER['country']}",
        f"FII+RH+{PAYEE['iban']}:{SUPPLIER['name']}+{PAYEE['bic']}:25:17",
        f"CUX+2:{CURRENCY}:4",
        "PAT+1++5:3:D:30",
    ]
    for i, name, q, unit, p in LINES:
        segments += [f"LIN+{i}", f"IMD+F++:::{name}", f"QTY+47:{q}:{unit}", f"MOA+203:{money(q * p)}", f"PRI+AAA:{money(p)}", f"TAX+7+VAT+++:::{VAT}+S"]
    segments += ["UNS+S", f"MOA+79:{money(NET)}", f"MOA+125:{money(NET)}", f"MOA+124:{money(TAX)}", f"MOA+77:{money(TOTAL)}",
                 f"TAX+7+VAT+++:::{VAT}+S", f"MOA+124:{money(TAX)}"]
    segments.append(f"UNT+{len(segments) + 1}+1")
    interchange = ["UNA:+.? '", f"UNB+UNOC:3+{SUPPLIER['org']}:ZZZ+{BUYER['org']}:ZZZ+130624:1200+TF1001"] + segments + ["UNZ+1+TF1001"]
    return interchange[0] + '\n' + "'\n".join(interchange[1:]) + "'\n"


def x12_810():
    def isa_field(value, width):
        return value.ljust(width)

    st = [
        'ST*810*0001',
        f'BIG*{ISSUE:%Y%m%d}*{INVOICE_ID}**{BUYER_REF}',
        'CUR*SE*NOK',
        f'N1*RE*{SUPPLIER["name"]}*1*{SUPPLIER["org"]}',
        f'N1*BT*{BUYER["name"]}*1*{BUYER["org"]}',
        f'ITD*01*3*****{DUE:%Y%m%d}*30',
    ]
    for i, name, q, unit, p in LINES:
        st += [f'IT1*{i}*{q}*{"HR" if unit == "HUR" else "EA"}*{p}**VP*TF-{i}', f'PID*F****{name}']
    st += [f'TDS*{int(TOTAL * 100)}', f'TXI*VA*{TAX}*{VAT}', f'CTT*{len(LINES)}']
    st.append(f'SE*{len(st) + 1}*0001')
    isa = ('ISA*00*' + isa_field('', 10) + '*00*' + isa_field('', 10) + '*ZZ*' + isa_field('TESTFILES', 15) + '*ZZ*'
           + isa_field('EXAMPLEBUYER', 15) + '*130624*1200*U*00401*000001001*0*T*>')
    assert len(isa) == 105
    segments = [isa, 'GS*IN*TESTFILES*EXAMPLEBUYER*20130624*1200*1001*X*004010', *st, 'GE*1*1001', 'IEA*1*000001001']
    return '~\n'.join(segments) + '~\n'


### SAF-T Financial 1.30

def saft():
    s, b = SUPPLIER, BUYER

    def address(p):
        return f'<Address><StreetName>{p["street"]}</StreetName><City>{p["city"]}</City><PostalCode>{p["zip"]}</PostalCode><Country>{p["country"]}</Country></Address>'

    accounts = [  # id, description, grouping category and code (naeringsspesifikasjon 2025-2026), opening, closing
        ('1500', 'Kundefordringer', 'balanseverdiForOmloepsmiddel', '1500', Decimal('0'), TOTAL),
        ('1920', 'Bankinnskudd', 'balanseverdiForOmloepsmiddel', '1920', Decimal('10000.00'), Decimal('10000.00')),
        ('2000', 'Aksjekapital', 'egenkapital', '2000', Decimal('-10000.00'), Decimal('-10000.00')),
        ('2700', 'Utgående merverdiavgift', 'kortsiktigGjeld', '2740', Decimal('0'), -TAX),
        ('3000', 'Salgsinntekt, avgiftspliktig', 'salgsinntekt', '3000', Decimal('0'), -NET),
    ]

    def balance(kind, value):
        return f'<{kind}DebitBalance>{money(value)}</{kind}DebitBalance>' if value >= 0 else f'<{kind}CreditBalance>{money(-value)}</{kind}CreditBalance>'

    account_xml = ''.join(
        f'<Account><AccountID>{a}</AccountID><AccountDescription>{d}</AccountDescription><GroupingCategory>{gc}</GroupingCategory>'
        f'<GroupingCode>{code}</GroupingCode><AccountType>GL</AccountType>{balance("Opening", o)}{balance("Closing", c)}</Account>'
        for a, d, gc, code, o, c in accounts)
    return f'''<?xml version="1.0" encoding="UTF-8"?>
<AuditFile xmlns="urn:StandardAuditFile-Taxation-Financial:NO">
  <Header>
    <AuditFileVersion>1.30</AuditFileVersion>
    <AuditFileCountry>NO</AuditFileCountry>
    <AuditFileDateCreated>2013-07-01</AuditFileDateCreated>
    <SoftwareCompanyName>test-files</SoftwareCompanyName>
    <SoftwareID>test-files domain.py</SoftwareID>
    <SoftwareVersion>1.0</SoftwareVersion>
    <Company>
      <RegistrationNumber>{s['org']}</RegistrationNumber>
      <Name>{s['name']}</Name>
      {address(s)}
      <Contact><ContactPerson><FirstName>Kari</FirstName><LastName>Nordmann</LastName></ContactPerson></Contact>
      <TaxRegistration><TaxRegistrationNumber>{s['vat']}</TaxRegistrationNumber></TaxRegistration>
      <BankAccount><IBANNumber>{PAYEE['iban']}</IBANNumber></BankAccount>
    </Company>
    <DefaultCurrencyCode>{CURRENCY}</DefaultCurrencyCode>
    <SelectionCriteria>
      <PeriodStart>6</PeriodStart>
      <PeriodStartYear>2013</PeriodStartYear>
      <PeriodEnd>6</PeriodEnd>
      <PeriodEndYear>2013</PeriodEndYear>
    </SelectionCriteria>
    <TaxAccountingBasis>A</TaxAccountingBasis>
  </Header>
  <MasterFiles>
    <GeneralLedgerAccounts>{account_xml}</GeneralLedgerAccounts>
    <Customers>
      <Customer>
        <RegistrationNumber>{b['org']}</RegistrationNumber>
        <Name>{b['name']}</Name>
        {address(b)}
        <CustomerID>10001</CustomerID>
        <BalanceAccount><AccountID>1500</AccountID><OpeningDebitBalance>0.00</OpeningDebitBalance><ClosingDebitBalance>{money(TOTAL)}</ClosingDebitBalance></BalanceAccount>
      </Customer>
    </Customers>
    <TaxTable>
      <TaxTableEntry>
        <TaxType>MVA</TaxType>
        <Description>Merverdiavgift</Description>
        <TaxCodeDetails>
          <TaxCode>3</TaxCode>
          <Description>Utgående mva, alminnelig sats</Description>
          <TaxPercentage>{VAT}</TaxPercentage>
          <Country>NO</Country>
          <StandardTaxCode>3</StandardTaxCode>
          <BaseRate>100</BaseRate>
        </TaxCodeDetails>
      </TaxTableEntry>
    </TaxTable>
  </MasterFiles>
  <GeneralLedgerEntries>
    <NumberOfEntries>1</NumberOfEntries>
    <TotalDebit>{money(TOTAL)}</TotalDebit>
    <TotalCredit>{money(TOTAL)}</TotalCredit>
    <Journal>
      <JournalID>S</JournalID>
      <Description>Sales</Description>
      <Type>S</Type>
      <Transaction>
        <TransactionID>{INVOICE_ID}</TransactionID>
        <Period>6</Period>
        <PeriodYear>2013</PeriodYear>
        <TransactionDate>{ISSUE}</TransactionDate>
        <TransactionType>Normal</TransactionType>
        <Description>Invoice {INVOICE_ID}</Description>
        <SystemEntryDate>{ISSUE}</SystemEntryDate>
        <GLPostingDate>{ISSUE}</GLPostingDate>
        <CustomerID>10001</CustomerID>
        <Line>
          <RecordID>1</RecordID>
          <AccountID>1500</AccountID>
          <CustomerID>10001</CustomerID>
          <Description>Invoice {INVOICE_ID}</Description>
          <DebitAmount><Amount>{money(TOTAL)}</Amount></DebitAmount>
          <ReferenceNumber>{KID}</ReferenceNumber>
        </Line>
        <Line>
          <RecordID>2</RecordID>
          <AccountID>3000</AccountID>
          <Description>Invoice {INVOICE_ID}</Description>
          <CreditAmount><Amount>{money(NET)}</Amount></CreditAmount>
          <TaxInformation>
            <TaxType>MVA</TaxType>
            <TaxCode>3</TaxCode>
            <TaxPercentage>{VAT}</TaxPercentage>
            <TaxBase>{money(NET)}</TaxBase>
            <CreditTaxAmount><Amount>{money(TAX)}</Amount></CreditTaxAmount>
          </TaxInformation>
        </Line>
        <Line>
          <RecordID>3</RecordID>
          <AccountID>2700</AccountID>
          <Description>Invoice {INVOICE_ID} VAT</Description>
          <CreditAmount><Amount>{money(TAX)}</Amount></CreditAmount>
        </Line>
      </Transaction>
    </Journal>
  </GeneralLedgerEntries>
</AuditFile>
'''


def write_business(tmp):
    import facturx
    import ofxtools.Parser
    import quiffen
    from pydifact.segmentcollection import Interchange

    business.mkdir(exist_ok=True)
    expected = {'invoice': {'id': INVOICE_ID, 'issue': str(ISSUE), 'due': str(DUE), 'currency': CURRENCY, 'net': money(NET),
                            'vat': money(TAX), 'total': money(TOTAL), 'kid': KID, 'supplier_org': SUPPLIER['org'],
                            'buyer_org': BUYER['org'], 'payee_iban': PAYEE['iban']}}

    ubl_schemas = [fetch(f'{UBL_BASE}/{name}', tmp / 'ubl' / name) for name in UBL_FILES]
    ubl_schemas += [fetch(f'{XSDS_BASE}/{path}', tmp / 'ubl' / 'external' / Path(path).name) for path in UBL_IMPORTS.values()]
    locations = {ns: (tmp / 'ubl' / 'external' / Path(path).name).as_uri() for ns, path in UBL_IMPORTS.items()}
    for xsd in ubl_schemas:
        xsd.write_text(re.sub(r'<(xsd?):import namespace="([^"]+)"\s*/>',
                              lambda m: f'<{m[1]}:import namespace="{m[2]}" schemaLocation="{locations[m[2]]}"/>', xsd.read_text()))
    schematron = Schematron(tmp)
    for name, payee in (('invoice_peppol_bis3_ehf.xml', PAYEE), ('invoice_peppol_bis3_ehf_changed_iban.xml', PAYEE_CHANGED)):
        path = business / name
        path.write_text(ubl_invoice(payee))
        xsd_validate(tmp / 'ubl' / 'maindoc' / 'UBL-Invoice-2.1.xsd', path)
        for sch in ('CEN-EN16931-UBL.sch', 'PEPPOL-EN16931-UBL.sch'):
            fatal, warns = schematron.failures(sch, path)
            if fatal:
                raise SystemExit(f'{name}: {sch}:\n' + '\n'.join(fatal))
            print(f'{name}: UBL 2.1 XSD, {sch}: valid ({len(warns)} warnings)')
    broken = tmp / 'broken_total.xml'
    broken.write_text(ubl_invoice(PAYEE).replace(f'<cbc:PayableAmount currencyID="{CURRENCY}">{money(TOTAL)}', f'<cbc:PayableAmount currencyID="{CURRENCY}">{money(TOTAL + 1)}'))
    fatal, _ = schematron.failures('CEN-EN16931-UBL.sch', broken)
    assert fatal, 'schematron did not catch a wrong PayableAmount'
    print(f'schematron self-test: wrong PayableAmount -> {fatal[0][:60]}')
    expected['invoice_peppol_bis3_ehf_changed_iban.xml'] = {
        'same_as': 'invoice_peppol_bis3_ehf.xml', 'changed': {'payee_iban': PAYEE_CHANGED['iban'], 'payee_bic': PAYEE_CHANGED['bic']},
        'note': 'schema- and rule-valid; only a check against the supplier master data finds the changed account'}

    pdf = invoice_pdf()
    for name, payee in (('invoice_factur-x_en16931.pdf', PAYEE), ('invoice_factur-x_en16931_changed_iban_xml_only.pdf', PAYEE_CHANGED)):
        xml = cii_invoice(payee).encode()
        cii_path = tmp / (name + '.xml')
        cii_path.write_bytes(xml)
        fatal, warns = schematron.failures('CEN-EN16931-CII.sch', cii_path)
        if fatal:
            raise SystemExit(f'{name}: CEN-EN16931-CII.sch:\n' + '\n'.join(fatal))
        result = facturx.generate_from_binary(pdf, xml, flavor='factur-x', level='en16931', check_xsd=True,
                                              pdf_metadata={'author': SUPPLIER['name'], 'keywords': 'Factur-X',
                                                            'title': f'Invoice {INVOICE_ID}', 'subject': f'Invoice {INVOICE_ID}'})
        (business / name).write_bytes(result)
        flavor, embedded = facturx.get_xml_from_pdf(result, check_xsd=True)
        assert embedded == xml, name
        print(f'{name}: {flavor} XML embedded, CII XSD + CEN-EN16931-CII.sch valid ({len(warns)} warnings)')
    expected['invoice_factur-x_en16931_changed_iban_xml_only.pdf'] = {
        'note': f'visible PDF page shows {PAYEE["iban"]}; the embedded factur-x.xml says {PAYEE_CHANGED["iban"]}'}

    (business / 'pain.001.001.09_credit_transfer.xml').write_text(pain001())
    xsd_validate(files('sepaxml') / 'schemas' / 'pain.001.001.09.xsd', business / 'pain.001.001.09_credit_transfer.xml')
    print('pain.001.001.09_credit_transfer.xml: pain.001.001.09 XSD valid')
    (business / 'camt.053.001.08_statement.xml').write_text(camt053())
    etree.parse(str(business / 'camt.053.001.08_statement.xml'))
    print('camt.053.001.08_statement.xml: well-formed (no XSD at hand)')

    (business / 'mt103.fin').write_bytes(mt103().encode('ascii'))
    for name, text in (('statement_ofx2.ofx', ofx2()), ('statement_ofx1_sgml.ofx', ofx1())):
        (business / name).write_bytes(text.encode('ascii'))
        tree = ofxtools.Parser.OFXTree()
        tree.parse(str(business / name))
        stmt = tree.convert().statements[0]
        assert stmt.transactions[0].trnamt == TOTAL and stmt.transactions[0].memo == OFX_TXN['memo'], name
        print(f'{name}: ofxtools reads {len(stmt.transactions)} transaction(s)')
    (business / 'statement.qif').write_text(qif())
    parsed = quiffen.Qif.parse(business / 'statement.qif', day_first=False)
    txns = parsed.accounts['Quiffen Default Account'].transactions['Bank']
    assert txns[0].amount == TOTAL, txns
    print(f'statement.qif: quiffen reads {len(txns)} transactions')

    (business / 'invoice_edifact_d96a.edi').write_text(edifact())
    text = (business / 'invoice_edifact_d96a.edi').read_text()
    with warnings.catch_warnings():
        warnings.filterwarnings('ignore', message='segments.xml not found')
        message = next(Interchange.from_str(text).get_messages())
    tags = [line.split('+', 1)[0] for line in text.splitlines()[1:]]
    unt = next(line for line in text.splitlines() if line.startswith('UNT+'))
    assert int(unt.split('+')[1]) == tags.index('UNT') - tags.index('UNH') + 1 == len(message.segments) + 2
    print(f'invoice_edifact_d96a.edi: pydifact reads INVOIC with {len(message.segments)} body segments, UNT count matches')
    (business / 'invoice_x12_810_4010.edi').write_text(x12_810())
    segs = [s.strip() for s in (business / 'invoice_x12_810_4010.edi').read_text().split('~') if s.strip()]
    st_i, se_i = next(i for i, s in enumerate(segs) if s.startswith('ST*')), next(i for i, s in enumerate(segs) if s.startswith('SE*'))
    assert int(segs[se_i].split('*')[1]) == se_i - st_i + 1 and len(segs[0]) == 105
    print(f'invoice_x12_810_4010.edi: {len(segs)} segments, SE count and ISA width ok')

    xsd = fetch(SAFT_URL, tmp / 'saft130.xsd')
    (business / 'saf-t_financial_no_1.30.xml').write_text(saft())
    xsd_validate(xsd, business / 'saf-t_financial_no_1.30.xml')
    print('saf-t_financial_no_1.30.xml: SAF-T Financial 1.30 XSD valid')

    (business / 'expected.json').write_text(json.dumps(expected, indent=2, ensure_ascii=False) + '\n')


### health

PATIENT = {'family': 'Doe', 'given': 'Jane', 'id': 'TF-0001', 'birth': date(1980, 1, 1), 'sex': 'F'}


def hl7_adt():
    p = PATIENT
    return '\r'.join([
        'MSH|^~\\&|TESTFILES|TF_HOSPITAL|RECEIVER|TF_LAB|20130624120000||ADT^A01^ADT_A01|MSG00001|P|2.5.1',
        'EVN|A01|20130624120000',
        f'PID|1||{p["id"]}^^^TF^MR||{p["family"]}^{p["given"]}||{p["birth"]:%Y%m%d}|{p["sex"]}|||1 Example Street^^London^^EC1A 1AA^GBR||+44 7700 900123',
        'PV1|1|I|WARD1^101^1^TF_HOSPITAL||||1234^Smith^Alex^^^Dr|||MED||||ADM|||||V00001|||||||||||||||||||||||||20130624120000',
        'OBX|1|NM|29463-7^Body weight^LN||65|kg|||||F',
    ]) + '\r'


def fhir_bundle():
    p = PATIENT
    return {
        'resourceType': 'Bundle', 'id': 'tf-bundle-1', 'type': 'collection', 'timestamp': '2013-06-24T12:00:00+00:00',
        'entry': [
            {'fullUrl': 'urn:uuid:3f1b0c52-6a1e-4a54-8b7e-7465737466a1', 'resource': {
                'resourceType': 'Patient', 'id': 'tf-0001',
                'identifier': [{'system': 'https://test-files.example/patients', 'value': p['id']}],
                'name': [{'family': p['family'], 'given': [p['given']]}], 'gender': 'female', 'birthDate': str(p['birth']),
                'telecom': [{'system': 'phone', 'value': '+44 7700 900123'}],
                'address': [{'line': ['1 Example Street'], 'city': 'London', 'postalCode': 'EC1A 1AA', 'country': 'GB'}]}},
            {'fullUrl': 'urn:uuid:3f1b0c52-6a1e-4a54-8b7e-7465737466a2', 'resource': {
                'resourceType': 'Observation', 'id': 'tf-weight-1', 'status': 'final',
                'category': [{'coding': [{'system': 'http://terminology.hl7.org/CodeSystem/observation-category', 'code': 'vital-signs'}]}],
                'code': {'coding': [{'system': 'http://loinc.org', 'code': '29463-7', 'display': 'Body weight'}]},
                'subject': {'reference': 'urn:uuid:3f1b0c52-6a1e-4a54-8b7e-7465737466a1'},
                'effectiveDateTime': '2013-06-24T12:00:00+00:00',
                'valueQuantity': {'value': 65, 'unit': 'kg', 'system': 'http://unitsofmeasure.org', 'code': 'kg'}}},
        ],
    }


def write_health():
    import hl7
    import numpy as np
    import pydicom
    from fhir.resources.R4B.bundle import Bundle
    from pydicom.dataset import FileDataset, FileMetaDataset
    from pydicom.uid import ExplicitVRLittleEndian, SecondaryCaptureImageStorage, generate_uid

    health.mkdir(exist_ok=True)
    (health / 'adt_a01_v2.5.1.hl7').write_bytes(hl7_adt().encode('ascii'))
    msg = hl7.parse((health / 'adt_a01_v2.5.1.hl7').read_text(newline=''))
    assert str(msg.segment('PID')[5]) == 'Doe^Jane'
    print(f'adt_a01_v2.5.1.hl7: {len(msg)} segments')

    (health / 'fhir_r4_bundle.json').write_text(json.dumps(fhir_bundle(), indent=2) + '\n')
    bundle = Bundle.model_validate_json((health / 'fhir_r4_bundle.json').read_text())
    print(f'fhir_r4_bundle.json: {len(bundle.entry)} entries, fhir.resources R4B model valid')

    p = PATIENT
    uid = lambda name: generate_uid(entropy_srcs=['test-files', name])
    meta = FileMetaDataset()
    meta.MediaStorageSOPClassUID = SecondaryCaptureImageStorage
    meta.MediaStorageSOPInstanceUID = uid('sop')
    meta.TransferSyntaxUID = ExplicitVRLittleEndian
    ds = FileDataset(None, {}, file_meta=meta, preamble=b'\0' * 128)
    ds.SOPClassUID, ds.SOPInstanceUID = SecondaryCaptureImageStorage, meta.MediaStorageSOPInstanceUID
    ds.StudyInstanceUID, ds.SeriesInstanceUID = uid('study'), uid('series')
    ds.PatientName, ds.PatientID, ds.PatientBirthDate, ds.PatientSex = f'{p["family"]}^{p["given"]}', p['id'], f'{p["birth"]:%Y%m%d}', p['sex']
    ds.StudyDate = ds.ContentDate = '20130624'
    ds.StudyTime = ds.ContentTime = '120000'
    ds.Modality, ds.ConversionType = 'OT', 'WSD'
    ds.InstitutionName, ds.ReferringPhysicianName = 'TF Hospital (fictional)', 'Smith^Alex'
    ds.AccessionNumber, ds.StudyID, ds.SeriesNumber, ds.InstanceNumber = 'TF1001', '1', 1, 1
    ds.SamplesPerPixel, ds.PhotometricInterpretation = 1, 'MONOCHROME2'
    ds.Rows = ds.Columns = 64
    ds.BitsAllocated, ds.BitsStored, ds.HighBit, ds.PixelRepresentation = 8, 8, 7, 0
    ds.PixelData = (np.add.outer(np.arange(64), np.arange(64)) * 2).astype(np.uint8).tobytes()
    ds.save_as(health / 'secondary_capture_synthetic_patient.dcm', enforce_file_format=True)
    back = pydicom.dcmread(health / 'secondary_capture_synthetic_patient.dcm')
    assert back.PatientID == p['id'] and back.pixel_array.shape == (64, 64)
    print('secondary_capture_synthetic_patient.dcm: pydicom reads pixel data and patient tags')


### genealogy and bibliography

GEDCOM_551 = '''0 HEAD
1 SOUR test-files
2 VERS 1.0
1 DATE 24 JUN 2013
1 GEDC
2 VERS 5.5.1
2 FORM LINEAGE-LINKED
1 CHAR UTF-8
0 @I1@ INDI
1 NAME Ola /Nordmann/
1 SEX M
1 BIRT
2 DATE 1 JAN 1950
2 PLAC Oslo, Norway
1 FAMS @F1@
0 @I2@ INDI
1 NAME Kari /Nordmann/
2 GIVN Kari
2 SURN Nordmann
1 SEX F
1 BIRT
2 DATE ABT 1952
2 PLAC Tromsø, Norway
1 FAMS @F1@
0 @I3@ INDI
1 NAME Åse /Nordmann/
1 SEX F
1 BIRT
2 DATE 24 JUN 1980
1 FAMC @F1@
1 NOTE Fictional person for test-files.
2 CONT Second line of the note.
0 @F1@ FAM
1 HUSB @I1@
1 WIFE @I2@
1 CHIL @I3@
1 MARR
2 DATE 1 JUN 1975
0 TRLR
'''

GEDCOM_7 = '''0 HEAD
1 GEDC
2 VERS 7.0
1 SOUR test-files
2 VERS 1.0
1 DATE 24 JUN 2013
0 @I1@ INDI
1 NAME Ola /Nordmann/
1 SEX M
1 BIRT
2 DATE 1 JAN 1950
1 FAMS @F1@
0 @I2@ INDI
1 NAME Kari /Nordmann/
1 SEX F
1 BIRT
2 DATE ABT 1952
1 FAMS @F1@
0 @I3@ INDI
1 NAME Åse /Nordmann/
1 SEX F
1 BIRT
2 DATE 24 JUN 1980
1 FAMC @F1@
1 NOTE Fictional person for test-files.
2 CONT Second line of the note.
0 @F1@ FAM
1 HUSB @I1@
1 WIFE @I2@
1 CHIL @I3@
1 MARR
2 DATE 1 JUN 1975
0 TRLR
'''

BIBTEX = r'''@article{nordmann2013files,
  author  = {Nordmann, Kari and Doe, Jane},
  title   = {Test Files for {Parsers}: A Survey},
  journal = {Journal of Fictional Testing},
  year    = {2013},
  volume  = {7},
  number  = {2},
  pages   = {101--120},
  doi     = {10.5555/test-files.2013.001}
}

@book{public2010lorem,
  author    = {Public, John Q.},
  title     = {Lorem Ipsum and Other Placeholder Texts},
  publisher = {Example Press},
  address   = {Springfield},
  year      = {2010},
  isbn      = {978-0-306-40615-7}
}

@inproceedings{aase2012unicode,
  author    = {Nordmann, {\AA}se and M{\"u}ller, J{\"o}rg},
  title     = {Unicode, {\LaTeX} Escapes and $\alpha$ in Titles},
  booktitle = {Proceedings of the Workshop on Odd Inputs},
  year      = {2012},
  pages     = {1--8},
  url       = {https://test-files.example/papers/unicode.pdf}
}

@misc{testfiles,
  author       = {{Test Files AS}},
  title        = {test-files},
  howpublished = {\url{https://test-files.example/}},
  note         = {Corporate author in double braces},
  year         = {2013}
}
'''

RIS = '''TY  - JOUR
AU  - Nordmann, Kari
AU  - Doe, Jane
TI  - Test Files for Parsers: A Survey
JO  - Journal of Fictional Testing
PY  - 2013
VL  - 7
IS  - 2
SP  - 101
EP  - 120
DO  - 10.5555/test-files.2013.001
ER  -

TY  - BOOK
AU  - Public, John Q.
TI  - Lorem Ipsum and Other Placeholder Texts
PB  - Example Press
CY  - Springfield
PY  - 2010
SN  - 978-0-306-40615-7
ER  -

TY  - CPAPER
AU  - Nordmann, Åse
AU  - Müller, Jörg
TI  - Unicode, LaTeX Escapes and α in Titles
T2  - Proceedings of the Workshop on Odd Inputs
PY  - 2012
SP  - 1
EP  - 8
UR  - https://test-files.example/papers/unicode.pdf
ER  -
'''


def write_reference():
    import bibtexparser
    import rispy
    from gedcom.parser import Parser

    reference.mkdir(exist_ok=True)
    (reference / 'family_5.5.1.ged').write_text(GEDCOM_551)
    (reference / 'family_7.0.ged').write_text(GEDCOM_7)
    parser = Parser()
    parser.parse_file(str(reference / 'family_5.5.1.ged'), strict=True)
    names = [' '.join(e.get_name()) for e in parser.get_root_child_elements() if e.get_tag() == 'INDI']
    assert names == ['Ola Nordmann', 'Kari Nordmann', 'Åse Nordmann'], names
    print(f'family_5.5.1.ged: python-gedcom reads {len(names)} individuals')
    lines = (reference / 'family_7.0.ged').read_text().splitlines()
    assert all(int(line.split(' ', 1)[0]) <= int(prev.split(' ', 1)[0]) + 1 for prev, line in zip(lines, lines[1:]))
    print('family_7.0.ged: level structure ok')

    (reference / 'references.bib').write_text(BIBTEX)
    library = bibtexparser.parse_string(BIBTEX)
    assert len(library.entries) == 4 and not library.failed_blocks
    print(f'references.bib: bibtexparser reads {len(library.entries)} entries')
    (reference / 'references.ris').write_text(RIS)
    entries = rispy.loads(RIS)
    assert [e['type_of_reference'] for e in entries] == ['JOUR', 'BOOK', 'CPAPER']
    print(f'references.ris: rispy reads {len(entries)} entries')


def main():
    with tempfile.TemporaryDirectory() as tmp:
        write_business(Path(tmp))
    write_health()
    write_reference()


if __name__ == '__main__':
    main()
