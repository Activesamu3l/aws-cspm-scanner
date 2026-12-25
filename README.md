# Serverless AWS CSPM Scanner

A serverless AWS Cloud Security Posture Management (CSPM) scanner built with Python, Boto3, and AWS Lambda. It runs seven read-only configuration checks across an AWS account and region, tracks finding state and scan history in DynamoDB, and sends Amazon SNS alerts for new or reopened `HIGH` and `CRITICAL` findings.

> **Validation:** 69 unit tests passing, and all seven controls run in a live AWS scan.

## Architecture

![Serverless AWS CSPM Scanner Architecture](architecture/cspm-architecture.svg)

## Security controls

| Control ID | Service | What it checks | Detection scope |
| :--- | :--- | :--- | :--- |
| `S3-001` | Amazon S3 | Effectively public bucket access | Bucket policies, bucket ACL grants, and account- and bucket-level Block Public Access settings, assessed to determine effective public exposure. |
| `SG-001` | Amazon EC2 | Public inbound Security Group exposure | Unrestricted IPv4 (`0.0.0.0/0`) and IPv6 (`::/0`) sources. TCP/UDP ports are classified by risk; all-protocol exposure is `CRITICAL`. Individual HTTP/HTTPS rules (ports 80 and 443) are excluded. |
| `RDS-001` | Amazon RDS | Unencrypted database storage | RDS DB instances where `StorageEncrypted` is explicitly `false`. |
| `EBS-001` | Amazon EBS | Unencrypted block storage | EBS volumes where `Encrypted` is explicitly `false`. |
| `IAM-001` | AWS IAM | Console users without MFA | IAM users with a console login profile and no assigned MFA device. Users without a console login profile are skipped. |
| `LAMBDA-001` | AWS Lambda | Public function invocation policy | Resource-based policies with an `Allow` wildcard principal and no recognised exact `aws:SourceAccount` or `aws:SourceArn` condition. |
| `CLOUDTRAIL-001` | AWS CloudTrail | Multi-region management event logging | At least one actively logging multi-region trail capturing both read and write management events (basic and supported advanced event selectors assessed). |

Each check assigns a severity based on the detected exposure. For example, public Lambda invocation is `CRITICAL`, public SSH/RDP/database exposure is `HIGH`, and other covered public TCP/UDP ports may be `MEDIUM`.

## Scan and finding lifecycle

1. **Trigger:** An Amazon EventBridge scheduled rule invokes `cspm-scanner`.
2. **Inspect:** Lambda calls AWS APIs through Boto3, runs all seven controls, and writes execution logs to CloudWatch.
3. **Normalise:** Detected issues return a control ID, finding ID, severity, affected resource, evidence, and remediation guidance.
4. **Persist:** `cspm-findings` stores current finding state; `cspm-scan-history` stores finding snapshots and a summary for each completed scan.
5. **Resolve:** After a completed scan, previously active findings no longer detected by an included check are marked `RESOLVED`.
6. **Notify:** Only new or reopened `HIGH` and `CRITICAL` findings are queued for SNS. Successful publishes are marked sent; failed publishes remain pending for retry. Already-active, already-notified findings do not re-alert, and `MEDIUM` findings are stored without SNS emails.

## Repository structure

```text
.
├── architecture/
│   ├── cspm-architecture.png
│   └── cspm-architecture.svg
├── infrastructure/
│   └── iam/
│       ├── lambda-trust-policy.json
│       ├── scanner-data-alert-policy.json
│       └── scanner-read-only-policy.json
├── scripts/
│   └── live_checks/
│       ├── run_s3_check.py
│       ├── run_security_group_check.py
│       ├── run_rds_check.py
│       └── run_ebs_check.py
├── src/
│   ├── checks/
│   ├── notifications/
│   ├── storage/
│   └── lambda_function.py
├── tests/
├── requirements-dev.txt
└── requirements-lambda.txt
```

## Configuration and IAM

**Example deployment resources**

- **Lambda:** `cspm-scanner` (handler `lambda_function.lambda_handler`, runtime `Python 3.14`)
- **DynamoDB:** `cspm-findings`, `cspm-scan-history`
- **SNS topic:** `cspm-security-alerts`
- **EventBridge rule:** `cspm-daily-scan` (`rate(1 day)`)

**Environment variables** (`AWS_REGION` is provided by Lambda; example policy ARNs use `eu-west-1`):

| Variable | Purpose |
| :--- | :--- |
| `FINDINGS_TABLE` | DynamoDB table for current findings |
| `HISTORY_TABLE` | DynamoDB table for snapshots and scan summaries |
| `SNS_TOPIC_ARN` | SNS topic ARN for alerts |

**Reference IAM policies ([`infrastructure/iam/`](infrastructure/iam/))**

- `lambda-trust-policy.json` allows AWS Lambda to assume the execution role.
- `scanner-read-only-policy.json` grants read-only inspection permissions for all seven checks, including IAM login-profile inspection, Lambda resource policies, and CloudTrail configuration.
- `scanner-data-alert-policy.json` grants DynamoDB and SNS permissions for persistence and alerting. Replace the `<AWS_ACCOUNT_ID>` placeholder and adjust the region, table, and topic names before attaching.

> **Note:** EventBridge also needs a separate Lambda resource-based permission allowing `events.amazonaws.com` to invoke `cspm-scanner`, scoped to the rule ARN and source account. This is distinct from the Lambda execution-role trust policy.

## Usage

### Run the unit tests

The suite uses mocks and requires no AWS access. Live-check scripts sit outside `tests/` so a normal `pytest` run never calls AWS APIs.

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

### Build and update the Lambda package

The ZIP must place `lambda_function.py`, `checks/`, `storage/`, and `notifications/` at the archive root.

```bash
rm -rf build deployment.zip
mkdir -p build
python -m pip install -r requirements-lambda.txt -t build/
cp -R src/. build/
(cd build && zip -qr ../deployment.zip .)
```

Deploy an update to an existing function:

```bash
export CSPM_AWS_PROFILE="your-aws-profile"
export CSPM_AWS_REGION="eu-west-1"

aws lambda update-function-code \
  --function-name cspm-scanner \
  --zip-file fileb://deployment.zip \
  --region "$CSPM_AWS_REGION" \
  --profile "$CSPM_AWS_PROFILE"
```

### Optional read-only live checks

These scripts query the account selected by your local AWS credentials, using the profile and region variables set above:

```bash
python scripts/live_checks/run_s3_check.py
python scripts/live_checks/run_security_group_check.py
python scripts/live_checks/run_rds_check.py
python scripts/live_checks/run_ebs_check.py
```

Terminal output includes account and resource details. Review and sanitise it before sharing.

## Validation results

Historical results; the live scan ran on **21 November 2026**.

- **Scheduled scan:** Successfully executed all seven controls against 7 S3 buckets, 4 Security Groups, 1 IAM user, and 1 Lambda function. No RDS DB instances, EBS volumes, or CloudTrail trails existed in the scanned region.
- **Findings:** Detected 3 `HIGH` findings: an effectively public S3 bucket configuration, unrestricted public SSH ingress, and no compliant multi-region CloudTrail management-event trail.
- **Unit tests:** 69 passing mocked tests covering individual security checks, the DynamoDB finding schema and lifecycle, and SNS notification behaviour.

## Scope and limitations

- Single-account educational project; it is not a multi-account platform or a replacement for AWS Security Hub, AWS Config, or commercial CSPM tools.
- No Terraform, CloudFormation, CDK, or SAM template is included; Lambda, DynamoDB, SNS, EventBridge, and invoke permissions must be provisioned separately.
- `IAM-001` assesses IAM users with console login profiles only (not the root user or IAM Identity Center users).
- `SG-001` checks unrestricted public IPv4/IPv6 ingress rules rather than full network-path reachability.
- `LAMBDA-001` inspects resource-based invocation policies only (not function code, execution roles, environment variables, or runtime vulnerabilities).
- `CLOUDTRAIL-001` checks for an active multi-region trail and management-event selectors only (not log storage, retention, delivery, encryption, or integrity validation).
- `RDS-001` and `EBS-001` flag only explicitly unencrypted resources; a count of zero means none existed in the scanned region, not that a resource passed.

## Security and cost considerations

Deployed resources such as Lambda, DynamoDB, SNS, EventBridge, and CloudWatch Logs may incur charges. Disable `cspm-daily-scan` when idle and review AWS billing before leaving an environment active.

Never commit AWS credentials, `.env` files, real account IDs, raw scan output, deployment ZIPs, or unredacted screenshots. Refer to [`.gitignore`](.gitignore) for excluded local files.

## Disclaimer

This project is intended for educational purposes and authorised security assessments. Only run it in AWS accounts you own or have explicit permission to assess. Review the source code and IAM permissions before deployment.