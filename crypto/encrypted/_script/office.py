#!/usr/bin/env python3
# LibreOffice saves the repo's lorem/countryinfo documents with password p4ssw0rd: ODF, OOXML (ECMA-376 Standard),
# Word/Excel 97 (it ignores the password for PowerPoint 97). Reopens each ODF file. Run inside the crypto/encrypted container.
import subprocess
import time
from pathlib import Path

import uno
from com.sun.star.beans import PropertyValue
from com.sun.star.connection import NoConnectException
from com.sun.star.lang import DisposedException

out = Path(__file__).resolve().parent.parent
root = out.parent.parent
PASSWORD = 'p4ssw0rd'
PIPE = 'test-files-office'
JOBS = {
    root / 'text/doc/lorem.docx': {
        'lorem_p4ssw0rd.odt': 'writer8',
        'lorem_ecma376_standard_p4ssw0rd.docx': 'MS Word 2007 XML',
        'lorem_p4ssw0rd.doc': 'MS Word 97',
    },
    root / 'data/countryinfo.xlsx': {
        'countryinfo_p4ssw0rd.ods': 'calc8',
        'countryinfo_ecma376_standard_p4ssw0rd.xlsx': 'Calc MS Excel 2007 XML',
        'countryinfo_p4ssw0rd.xls': 'MS Excel 97',
    },
    root / 'text/doc/lorem.pptx': {
        'lorem_p4ssw0rd.odp': 'impress8',
        'lorem_ecma376_standard_p4ssw0rd.pptx': 'Impress MS PowerPoint 2007 XML',
    },
}


def props(**kwargs):
    return tuple(PropertyValue(Name=k, Value=v) for k, v in kwargs.items())


def url(path):
    return uno.systemPathToFileUrl(str(path.resolve()))


def connect():
    local = uno.getComponentContext()
    resolver = local.ServiceManager.createInstanceWithContext('com.sun.star.bridge.UnoUrlResolver', local)
    for _ in range(60):
        try:
            return resolver.resolve(f'uno:pipe,name={PIPE};urp;StarOffice.ComponentContext')
        except NoConnectException:
            time.sleep(1)
    raise SystemExit('soffice did not accept a UNO connection within 60 s')


def main():
    soffice = subprocess.Popen(['soffice', '--headless', '--invisible', '--norestore', '--nologo', f'--accept=pipe,name={PIPE};urp;'])
    ctx = connect()
    desktop = ctx.ServiceManager.createInstanceWithContext('com.sun.star.frame.Desktop', ctx)
    for source, targets in JOBS.items():
        doc = desktop.loadComponentFromURL(url(source), '_blank', 0, props(Hidden=True))
        for name, filter_name in targets.items():
            doc.storeToURL(url(out / name), props(FilterName=filter_name, Password=PASSWORD))
            print(f'{name}: {filter_name}')
        doc.close(True)
    for targets in JOBS.values():
        for name in (n for n in targets if n.endswith(('.odt', '.ods', '.odp'))):
            doc = desktop.loadComponentFromURL(url(out / name), '_blank', 0, props(Hidden=True, Password=PASSWORD))
            if doc is None:
                raise SystemExit(f'{name}: LibreOffice cannot open it with the password')
            doc.close(True)
    try:
        desktop.terminate()
    except DisposedException:
        pass
    soffice.wait(timeout=60)


if __name__ == '__main__':
    main()
