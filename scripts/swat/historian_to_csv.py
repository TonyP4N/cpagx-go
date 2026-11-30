"""Convert a SWaT historian workbook (e.g. A6 Dec2019.xlsx) to the process CSV the
dual-source profile reads: one ISO-8601 UTC `time` column plus selected tags.

SWaT historian timestamps are local plant time without a zone (GMT+8 for the
2019 A6 collection); pass --utc-offset accordingly. Values are copied unchanged;
empty cells stay empty (the analysis treats them as missing, never interpolated).
Requires openpyxl. Data stays local: do not commit SWaT data (iTrust licence).
"""
import argparse
import csv
from datetime import datetime, timedelta, timezone
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('workbook')
    parser.add_argument('--output', required=True)
    parser.add_argument('--columns', required=True, help='comma separated historian columns, e.g. FIT101.Pv,MV101.Status')
    parser.add_argument('--time-column', default='t_stamp')
    parser.add_argument('--utc-offset', type=float, default=8.0, help='hours east of UTC for the historian clock')
    parser.add_argument('--start', help='keep rows at or after this ISO time (with zone)')
    parser.add_argument('--end', help='keep rows at or before this ISO time (with zone)')
    args = parser.parse_args()
    import openpyxl
    zone = timezone(timedelta(hours=args.utc_offset))
    low = datetime.fromisoformat(args.start.replace('Z', '+00:00')) if args.start else None
    high = datetime.fromisoformat(args.end.replace('Z', '+00:00')) if args.end else None
    sheet = openpyxl.load_workbook(args.workbook, read_only=True, data_only=True).active
    rows = sheet.iter_rows(values_only=True)
    # SWaT workbooks carry a title block above the header (A6 Dec2019.xlsx: row 10).
    header = []
    for _ in range(50):
        candidate = next(rows, None)
        if candidate is None:
            break
        candidate = [str(h).strip() if h is not None else '' for h in candidate]
        if args.time_column in candidate:
            header = candidate
            break
    if not header:
        sys.exit(f'no header row with {args.time_column!r} in the first 50 rows')
    wanted = [c.strip() for c in args.columns.split(',') if c.strip()]
    missing = [c for c in [args.time_column, *wanted] if c not in header]
    if missing:
        sys.exit('columns not in workbook: ' + ', '.join(missing))
    index = {name: header.index(name) for name in [args.time_column, *wanted]}
    written = 0
    with open(args.output, 'w', newline='') as out:
        writer = csv.writer(out)
        writer.writerow(['time', *[c.replace('.', '_') for c in wanted]])
        for row in rows:
            stamp = row[index[args.time_column]]
            if stamp is None:
                continue
            if not isinstance(stamp, datetime):
                stamp = datetime.fromisoformat(str(stamp).strip())
            stamp = (stamp if stamp.tzinfo else stamp.replace(tzinfo=zone)).astimezone(timezone.utc)
            if (low and stamp < low) or (high and stamp > high):
                continue
            values = ['' if row[index[c]] is None else row[index[c]] for c in wanted]
            writer.writerow([stamp.isoformat().replace('+00:00', 'Z'), *values])
            written += 1
    print(f'{written} rows -> {args.output}')


if __name__ == '__main__':
    main()
