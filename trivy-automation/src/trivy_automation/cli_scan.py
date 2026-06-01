from __future__ import annotations

import argparse
import logging
import sys

from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

from trivy_automation.config import get_settings
from trivy_automation.scanner_service import ScannerService


def _configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Discover ECR images (staging/dev/prod prefixes), run Trivy, append JSONL report.",
    )
    parser.add_argument(
        "--list-only",
        action="store_true",
        help="Print discovered image URIs and exit without scanning.",
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)

    _configure_logging(args.verbose)

    settings = get_settings()
    service = ScannerService(settings=settings)

    try:
        if args.list_only:
            images = service.list_images()
            for ref in images:
                print(ref.image_uri)
            logging.info("%d images (list-only)", len(images))
            return 0

        ok, fail = service.scan_all()
        logging.info("Finished: %d succeeded, %d failed", ok, fail)
        return 0 if fail == 0 else 1
    except NoCredentialsError:
        logging.error(
            "AWS credentials not found. Configure one of: "
            "`aws configure` or `aws sso login --profile <name>`, "
            "or set AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY (and optional AWS_SESSION_TOKEN). "
            "If you use a named profile, set AWS_PROFILE in .env (run from the directory that contains .env). "
            "Current AWS_PROFILE=%r AWS_REGION=%r",
            settings.aws_profile,
            settings.aws_region,
        )
        return 1
    except ClientError as exc:
        logging.error("AWS API error: %s", exc)
        return 1
    except BotoCoreError as exc:
        logging.error("AWS client error: %s", exc)
        return 1


def cli() -> None:
    """Setuptools / ``python -m`` entrypoint."""
    raise SystemExit(main(sys.argv[1:]))


if __name__ == "__main__":
    cli()
