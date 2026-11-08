from pathlib import Path
from detlab.pack import build_pack
from detlab.pack_export import write_pack_reports
from tests.test_pack_capacity import capacity_inputs


def main():
    root = Path(__file__).resolve().parents[1]
    inputs = root / 'output/capacity-inputs'
    inputs.mkdir(parents=True, exist_ok=True)
    paths, events = capacity_inputs(inputs)
    write_pack_reports(build_pack(paths[:32], events), root / 'output/capacity32', overwrite=True)
    write_pack_reports(build_pack(paths, events), root / 'output/capacity64', overwrite=True)


if __name__ == '__main__':
    main()
