import argparse
from .config import Settings
from .graph import build_graph


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the read-only MongoDB ModSecurity workflow")
    parser.add_argument("--hours", type=int, default=None, help="Rolling analysis window")
    args = parser.parse_args()
    settings = Settings()
    if args.hours:
        settings.analysis_hours = args.hours
    result = build_graph().invoke({"settings": settings})
    print(f"Analyzed {result['findings']['event_count']} events; risk={result['findings']['risk']}")
    print(f"Report: {result['report_path']}")


if __name__ == "__main__":
    main()
