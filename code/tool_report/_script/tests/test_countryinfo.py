# Tests for code/countryinfo/python, with one deliberate failure, a skip and an xfail so every report status appears.
import os
import runpy
import sys
from pathlib import Path

import pytest

PROGRAM = Path(__file__).resolve().parents[3] / 'countryinfo/python/countryinfo.py'
DATA = os.environ['COUNTRYINFO_DATA']


def run(monkeypatch, capsys, path):
    monkeypatch.setattr(sys, 'argv', [str(PROGRAM), path])
    runpy.run_path(str(PROGRAM), run_name='__main__')
    return capsys.readouterr().out.splitlines()


def test_sorted_by_population(monkeypatch, capsys):
    rows = [int(line.split()[1]) for line in run(monkeypatch, capsys, DATA)[:-1]]
    assert rows == sorted(rows, reverse=True)


def test_total_is_sum(monkeypatch, capsys, record_property):
    lines = run(monkeypatch, capsys, DATA)
    total = int(lines[-1].split()[1])
    record_property('total', total)
    assert total == sum(int(line.split()[1]) for line in lines[:-1])


def test_missing_file(monkeypatch, capsys):
    with pytest.raises(FileNotFoundError):
        run(monkeypatch, capsys, 'data/does_not_exist.json')


def test_deliberate_failure(monkeypatch, capsys):
    print('stdout captured for the report')
    first = run(monkeypatch, capsys, DATA)[0].split()[0]
    assert first == 'atlantis', 'deliberate failure for report importers'


@pytest.mark.skip(reason='deliberate skip: CSV input is covered by the C version')
def test_csv_input():
    pass


@pytest.mark.xfail(reason='deliberate xfail: languages are not sorted', strict=True)
def test_languages_sorted(monkeypatch, capsys):
    for line in run(monkeypatch, capsys, DATA)[:-1]:
        languages = line.split(None, 2)[2].split(', ')
        assert languages == sorted(languages)
