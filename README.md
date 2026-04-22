<<<<<<< HEAD
# S3 Security Scanner

![Python](https://img.shields.io/badge/Python-3.9%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![AWS](https://img.shields.io/badge/AWS-S3-orange)

A comprehensive security scanner for AWS S3 buckets that checks for common security misconfigurations and provides detailed reports.

## Features

- **ACL Analysis** - Detects public and cross-account access
- **Block Public Access** - Verifies BPA settings are enabled
- **Encryption** - Confirms default encryption is configured
- **Versioning** - Checks if versioning is enabled
- **Logging** - Validates access logging is enabled
- **Policy Analysis** - Reviews bucket policies for dangerous patterns
- **Risk Scoring** - Calculates overall security score (0-100)
- **Parallel Scanning** - Fast multi-bucket scanning
- **Beautiful Reports** - JSON and HTML output formats

## Prerequisites

- Python 3.9+
- AWS credentials configured
- IAM permissions (see below)

## Required IAM Policy

Attach this policy to your IAM user/role:

```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "s3:ListAllMyBuckets",
                "s3:GetBucketAcl",
                "s3:GetBucketPolicy",
                "s3:GetBucketPolicyStatus",
                "s3:GetEncryptionConfiguration",
                "s3:GetBucketVersioning",
                "s3:GetBucketLogging",
                "s3:GetPublicAccessBlock",
                "s3:GetBucketLocation",
                "s3:HeadBucket"
            ],
            "Resource": "*"
        }
    ]
}
```

## Installation

```bash
# Clone the repository
git clone https://github.com/your-repo/s3-security-scanner.git
cd s3-security-scanner

# Create virtual environment
python -m venv venv
source venv/bin/activate  # Linux/Mac
# or
venv\Scripts\activate  # Windows

# Install dependencies
pip install -r requirements.txt
```

## Usage

### Scan a single bucket

```bash
python cli.py --bucket my-bucket-name
```

### Scan all buckets

```bash
python cli.py --all-buckets
```

### Use specific AWS profile

```bash
python cli.py --all-buckets --profile my-aws-profile
```

### Specify region

```bash
python cli.py --all-buckets --region us-west-2
```

### Generate specific output format

```bash
# JSON only
python cli.py --all-buckets --format json --output my_report

# HTML only
python cli.py --all-buckets --format html --output my_report

# Both formats
python cli.py --all-buckets --format both --output my_report
```

### Adjust parallel workers

```bash
python cli.py --all-buckets --max-workers 20
```

## Output Example

```
███████╗ ██████╗ ██╗   ██╗██╗   ██╗███████╗
██╔════╝██╔═══██╗╚██╗ ██╔╝██║   ██║╚══███╔╝
█████╗  ██║   ██║ ╚████╔╝ ██║   ██║  ███╔╝
██╔══╝  ██║   ██║  ╚██╔╝  ██║   ██║ ███╔╝
██║     ╚██████╔╝   ██║   ╚██████╔╝███████╗
╚═╝      ╚═════╝    ╚═╝    ╚═════╝ ╚══════╝

[bold]AWS Region:[/bold] us-east-1

[yellow]Authenticating with AWS...[/yellow]
[green]✓[/green] Authentication successful
[green]✓[/green] Permissions validated

[yellow]Discovering buckets...[/yellow]
[green]✓[/green] Found 5 bucket(s) to scan

[yellow]Scanning buckets...[/yellow]
[green]✓[/green] Completed scanning 5 bucket(s)

 Bucket           Issues    Status
 ────────────────  ────────  ──────
 my-bucket-1       0         [green]PASS[/green]
 my-bucket-2       2         [red]FAIL[/red]
 my-bucket-3       1         [red]FAIL[/red]
 ...

[bold]Overall Risk Score:[/bold] 75/100 (MEDIUM)

[bold]Severity Summary:[/bold]
  [red]CRITICAL:[/red] 0
  [yellow]HIGH:[/yellow] 2
  [blue]MEDIUM:[/blue] 1
  [green]PASS:[/green] 27
```

## Project Structure

```
s3-security-scanner/
├── scanner/
│   ├── __init__.py
│   ├── auth.py          # AWS authentication
│   ├── discovery.py     # Bucket discovery
│   ├── scanner.py       # Main scanning logic
│   ├── risk.py          # Risk scoring
│   ├── reporting.py     # Report generation
│   └── checks/
│       ├── __init__.py
│       ├── acl.py       # ACL checks
│       ├── bpa.py       # Block Public Access
│       ├── encryption.py
│       ├── versioning.py
│       ├── logging.py
│       └── policy.py
├── tests/
│   ├── conftest.py
│   └── test_acl.py
├── cli.py               # CLI entry point
├── requirements.txt
├── README.md
└── .gitignore
```

## Testing

```bash
# Install test dependencies
pip install pytest moto

# Run tests
pytest tests/
```

## Security Checks

| Check | Severity | Description |
|-------|----------|-------------|
| Block Public Access | CRITICAL | Verifies BPA settings are enabled |
| Bucket Policy | CRITICAL | Checks for dangerous policy patterns |
| Public ACL | HIGH | Detects public access via ACL |
| Default Encryption | HIGH | Confirms encryption is enabled |
| Versioning | MEDIUM | Verifies versioning is enabled |
| Access Logging | MEDIUM | Confirms logging is configured |

## Risk Score

- **CRITICAL** (0-39): Immediate action required
- **HIGH** (40-59): Address within 30 days
- **MEDIUM** (60-79): Address within 90 days
- **LOW** (80-100): Good security posture

## Troubleshooting

### No buckets found
- Ensure you have `s3:ListAllMyBuckets` permission
- Try using `--profile` to specify correct AWS profile

### Access Denied errors
- Verify IAM permissions are attached
- Check bucket policies that may restrict access

### Module not found errors
- Ensure virtual environment is activated
- Run `pip install -r requirements.txt`

## License

MIT License - See LICENSE file for details.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Run tests
5. Submit a pull request
=======
# S3-security-scanner
S3 Security Scanner is a Python CLI tool that audits AWS S3 buckets for security misconfigurations following CIS benchmarks. It performs 6 automated checks (ACL, Block Public Access, encryption, versioning, logging, bucket policies), calculates a 0-100 security score, and generates professional JSON/HTML reports.
>>>>>>> 84c7a63fee17e4137f9b1a8d7b8537327d752c6f
