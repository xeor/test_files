#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["openpyxl", "xlwt", "numbers-parser"]
# ///
# Legacy and Apple spreadsheets of data/countryinfo.json, and XLSX edge cases.
import json
import zipfile
from datetime import date, datetime
from pathlib import Path

import openpyxl
import xlwt
from numbers_parser import Document
from openpyxl.comments import Comment
from openpyxl.utils.datetime import CALENDAR_MAC_1904
from openpyxl.workbook.defined_name import DefinedName
from openpyxl.worksheet.datavalidation import DataValidation

data_dir = Path(__file__).resolve().parent.parent
edge = data_dir / 'edge_case'
countries = json.loads((data_dir / 'countryinfo.json').read_text())
header = ['country', 'population', 'data_age', 'languages']
rows = [[name, info['population'], info['data_age'], ', '.join(info['languages'])] for name, info in countries.items()]
FIXED = datetime(2013, 6, 24)

# XLS (BIFF8, Excel 97-2003)
book = xlwt.Workbook(encoding='utf-8')
sheet = book.add_sheet('countryinfo')
for c, value in enumerate(header):
    sheet.write(0, c, value)
for r, row in enumerate(rows, 1):
    for c, value in enumerate(row):
        sheet.write(r, c, value)
book.save(str(data_dir / 'countryinfo.xls'))

# Apple Numbers
numbers = Document(num_rows=len(rows) + 1, num_cols=len(header))
table = numbers.sheets[0].tables[0]
for c, value in enumerate(header):
    table.write(0, c, value)
for r, row in enumerate(rows, 1):
    for c, value in enumerate(row):
        table.write(r, c, value)
numbers.save(str(data_dir / 'countryinfo.numbers'))


def save(workbook, path):
    workbook.properties.created = workbook.properties.modified = FIXED
    workbook.save(path)
    # Fixed zip timestamps for reproducible output
    with zipfile.ZipFile(path) as source:
        entries = [(info, source.read(info)) for info in source.infolist()]
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as target:
        for info, content in entries:
            info.date_time = (2013, 6, 24, 0, 0, 0)
            target.writestr(info, content)


# Formulas (no cached values: readers that do not calculate see empty cells), sheets, merged cells, names, validation, comments
wb = openpyxl.Workbook()
ws = wb.active
ws.title = 'Data'
ws.append(header)
for row in rows:
    ws.append(row)
ws.freeze_panes = 'A2'
ws['F1'] = 'Merged header over F1:H1'
ws.merge_cells('F1:H1')
ws['A1'].comment = Comment('Comment on A1', 'test_files')
ws.auto_filter.ref = f'A1:D{len(rows) + 1}'
validation = DataValidation(type='whole', operator='greaterThan', formula1='0', showErrorMessage=True)
ws.add_data_validation(validation)
validation.add(f'B2:B{len(rows) + 1}')
ws['A8'] = 'link'
ws['A8'].hyperlink = 'https://test-files.example/'
calc = wb.create_sheet('Formulas')
last = len(rows) + 1
for cell, formula in [
    ('A1', f'=SUM(Data!B2:B{last})'),
    ('A2', f'=AVERAGE(Data!B2:B{last})'),
    ('A3', f'=VLOOKUP("india",Data!A2:D{last},2,FALSE)'),
    ('A4', '=IF(A1>1000000000,"big","small")'),
    ('A5', '=1/0'),
    ('A6', '=TotalPopulation'),
    ('A7', '=A8+1'),
    ('A8', '=A7+1'),
    ('A9', '=CONCAT("a","b")'),
    ('A10', '=TEXT(DATE(2013,6,24),"yyyy-mm-dd")'),
]:
    calc[cell] = formula
    calc[cell.replace('A', 'B')] = formula.lstrip('=') + ('  (circular reference)' if cell in ('A7', 'A8') else '')
wb.defined_names['TotalPopulation'] = DefinedName('TotalPopulation', attr_text=f'Data!$B$2:$B${last}')
hidden = wb.create_sheet('Hidden')
hidden['A1'] = 'hidden sheet'
hidden.sheet_state = 'hidden'
very_hidden = wb.create_sheet('VeryHidden')
very_hidden['A1'] = 'veryHidden sheet: not listed in Excel unhide dialog'
very_hidden.sheet_state = 'veryHidden'
save(wb, edge / 'xlsx_formulas_names_merged_hidden_sheets.xlsx')

# 1904 date system: the same serial numbers mean dates four years later than in the 1900 system
wb = openpyxl.Workbook()
wb.epoch = CALENDAR_MAC_1904
ws = wb.active
ws.append(['date', 'serial in 1904 system'])
for d in (date(1904, 1, 2), date(2013, 6, 24), date(2038, 1, 19)):
    ws.append([d, (d - date(1904, 1, 1)).days])
save(wb, edge / 'xlsx_date_system_1904.xlsx')

# 1900 leap year bug: serial 60 is 1900-02-29, a date that does not exist; raw serials with date format
wb = openpyxl.Workbook()
ws = wb.active
ws.append(['serial', 'as date (Excel shows)', 'note'])
for serial, note in [(0, '1900-01-00'), (1, '1900-01-01'), (59, '1900-02-28'), (60, '1900-02-29 (does not exist)'),
                     (61, '1900-03-01'), (2958465, '9999-12-31, last valid'), (-1, 'negative: ##### in Excel')]:
    ws.append([serial, serial, note])
    ws.cell(ws.max_row, 2).number_format = 'yyyy-mm-dd'
save(wb, edge / 'xlsx_dates_1900_leap_year_bug.xlsx')

# Used range at the last cell XFD1048576
wb = openpyxl.Workbook()
ws = wb.active
ws['A1'] = 'first'
ws['XFD1048576'] = 'last cell'
save(wb, edge / 'xlsx_last_cell_xfd1048576.xlsx')
