# Serverless AWS Cloud Security Posture Management (CSPM) Scanner

A serverless AWS security assessment tool built with **Python, Boto3 and AWS Lambda**. It runs seven read-only configuration checks, records findings and scan history in DynamoDB, and sends SNS notifications for new or reopened HIGH and CRITICAL findings.

## Project overview

The scanner is designed to identify selected AWS security misconfigurations in an account and region. An Amazon EventBridge scheduled rule invokes the Lambda function. The function inspects AWS configuration through Boto3, combines the results into findings, persists the current state and scan history, and publishes eligible alerts through Amazon SNS.

This is an educational cloud security engineering project. It is not a complete replacement for AWS Security Hub, AWS Config, or a commercial CSPM platform.

## Security controls

| Control ID | Service | What it checks | Detection scope |
|---|---|---|---|
| `S3-001` | Amazon S3 | Effectively public bucket access | Bucket policies, bucket ACL grants, and account-/bucket-level Block Public Access settings |
| `SG-001` | Amazon EC2 | Public inbound Security Group exposure | Unrestricted IPv4 (`0.0.0.0/0`) and IPv6 (`::/0`) sources. TCP/UDP ports are classified by risk; all-protocol exposure is CRITICAL. Individual HTTP/HTTPS rules on ports 80 and 443 are excluded. |
| `RDS-001` | Amazon RDS | Unencrypted database storage | RDS DB instances whose `StorageEncrypted` value is explicitly `false` |
| `EBS-001` | Amazon EBS | Unencrypted block storage | EBS volumes whose `Encrypted` value is explicitly `false` |
| `IAM-001` | AWS IAM | Console users without MFA | IAM users with a console login profile and no assigned MFA device. Users without a console login profile are skipped. |
| `LAMBDA-001` | AWS Lambda | Public function invocation policy | Resource-based policies with an `Allow` wildcard principal and no recognised exact `aws:SourceAccount` or `aws:SourceArn` condition |
| `CLOUDTRAIL-001` | AWS CloudTrail | Multi-region management event logging | At least one actively logging multi-region trail must capture both read and write management events. Basic and supported advanced event selectors are assessed. |

Severity is assigned by each check. For example, public Lambda invocation is CRITICAL, public SSH/RDP/database exposure is HIGH, and other covered public TCP/UDP ports may be MEDIUM. The SNS notifier publishes only HIGH and CRITICAL findings.

## Scan and finding lifecycle

1. **Trigger:** an EventBridge scheduled rule invokes `cspm-scanner`.
2. **Inspect:** Lambda calls AWS APIs through Boto3 and runs the seven controls.
3. **Normalise:** detected issues are returned with a control ID, finding ID, severity, affected resource, evidence and remediation guidance.
4. **Persist:** `cspm-findings` stores the current state of findings. `cspm-scan-history` stores finding snapshots and a summary for each completed scan.
5. **Resolve:** after a completed scan, previously active findings that are no longer detected by a check included in that scan are marked `RESOLVED`.
6. **Notify:** new or reopened HIGH and CRITICAL findings are queued for SNS. Successful publications are marked as sent; failed publications remain pending for a later retry.

The notifier does not repeatedly alert on an already-active finding that has already been notified. MEDIUM findings are stored but do not generate SNS email alerts.

## AWS resources and configuration

The deployed example uses:

- AWS Lambda function: `cspm-scanner`
- Lambda handler: `lambda_function.lambda_handler`
- Lambda runtime: Python 3.14
- DynamoDB tables: `cspm-findings` and `cspm-scan-history`
- SNS topic: `cspm-security-alerts`
- EventBridge scheduled rule: `cspm-daily-scan`

The rule was configured with a `rate(1 day)` expression for validation and was disabled after the successful scheduled-scan test. It should remain disabled while the project is idle; enable it only when you intend to resume scheduled scans.

The Lambda function expects these environment variables:

| Variable | Purpose |
|---|---|
| `FINDINGS_TABLE` | DynamoDB table for current findings |
| `HISTORY_TABLE` | DynamoDB table for finding snapshots and scan summaries |
| `SNS_TOPIC_ARN` | SNS topic ARN used to publish alerts |

`AWS_REGION` is supplied by the Lambda runtime. The example's IAM policy ARNs use `eu-west-1`; update the region and account ID when adapting the templates.

### IAM permissions

The repository includes reference policies under [`infrastructure/iam/`](infrastructure/iam/):

- `lambda-trust-policy.json` allows AWS Lambda to assume the execution role.
- `scanner-read-only-policy.json` contains the read permissions used by the seven checks, including IAM login-profile inspection, Lambda resource policies and CloudTrail configuration.
- `scanner-data-alert-policy.json` contains the DynamoDB and SNS permissions used by persistence and alerting.

The data/alert policy uses the literal placeholder `<AWS_ACCOUNT_ID>` in resource ARNs. Replace it with the target account ID before attaching the policy. Review the region, table names, topic name and actions against your deployment before use. These are example IAM policy documents, not an automated infrastructure deployment. The EventBridge rule also needs a separate Lambda resource-based permission allowing `events.amazonaws.com` to invoke the function, scoped to the intended rule ARN and source account; this is distinct from the Lambda execution-role trust policy.

## Repository structure

```text
.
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

## Run the unit tests

Use Python and install the development dependencies:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

The unit tests use mocks and do not need access to an AWS account. The repository's live-check scripts are kept outside the `tests/` directory so a normal pytest run does not unexpectedly call AWS APIs.

## Build and update the Lambda package

The deployment package must place `lambda_function.py`, `checks/`, `storage/` and `notifications/` at the ZIP root. From the repository root, build it with:

```bash
rm -rf build deployment.zip
mkdir -p build
python -m pip install -r requirements-lambda.txt -t build/
cp -R src/. build/
(cd build && zip -qr ../deployment.zip .)
```

To update an existing function, use the AWS CLI with credentials for the intended account:

```bash
aws lambda update-function-code \
  --function-name cspm-scanner \
  --zip-file fileb://deployment.zip \
  --region "$CSPM_AWS_REGION" \
  --profile "$CSPM_AWS_PROFILE"
```

The ZIP is a generated deployment artefact and is intentionally excluded from Git. The repository does not automate creation of the Lambda function, DynamoDB tables, SNS topic, EventBridge rule or its invoke permission.

## Optional read-only live checks

The scripts in `scripts/live_checks/` call AWS APIs against the account selected by your local AWS credentials. They are not required for the unit test suite. Configure a profile and region, then run only the check you intend to execute:

```bash
export CSPM_AWS_PROFILE="your-aws-profile"
export CSPM_AWS_REGION="eu-west-1"

python scripts/live_checks/run_s3_check.py
python scripts/live_checks/run_security_group_check.py
python scripts/live_checks/run_rds_check.py
python scripts/live_checks/run_ebs_check.py
```

These checks are read-only, but they display account and resource details in terminal output. Review and sanitise that output before sharing it.

## Example validation results

A scheduled scan completed successfully on **21 November 2026** and ran all seven controls. That run inspected 7 S3 buckets, 4 Security Groups, 1 IAM user and 1 Lambda function. It found no RDS DB instances, EBS volumes or CloudTrail trails in the scanned region. It reported three HIGH findings: an effectively public S3 bucket configuration, unrestricted public SSH ingress, and the absence of a compliant multi-region CloudTrail management-event trail.

The local unit-test suite contains **69 passing tests** covering the individual checks, the finding schema required by DynamoDB persistence, DynamoDB finding lifecycle, and SNS notification behaviour.

## Scope and limitations

- The IAM control checks IAM users with console login profiles. It does not assess the AWS account root user or IAM Identity Center users.
- Security Group detection is focused on unrestricted public IPv4/IPv6 ingress and the TCP/UDP/all-protocol logic described above; it is not a complete network-path or reachability analysis.
- Lambda detection evaluates resource-based invocation policies. It is not a general review of function code, execution roles, environment variables or runtime vulnerabilities.
- The CloudTrail control checks for a qualifying multi-region trail and management-event selectors. It does not assess every aspect of log storage, retention, delivery, encryption or integrity validation.
- RDS and EBS findings are only produced when the relevant APIs return resources explicitly marked as unencrypted. A scan count of zero means no resources of that type were found in the scanned region; it does not mean the control assessed a live resource.
- The repository includes source code, tests and IAM policy examples. It does not currently provide a Terraform, CloudFormation, CDK or SAM template for provisioning the full environment.
- This is a single-account educational project, not a multi-account organisation-wide CSPM service.

## Security and cost considerations

The scanner uses read-only AWS inspection permissions for the assessed services. Separate permissions are used for writing DynamoDB findings/history and publishing SNS alerts. AWS resources may incur charges while deployed, including Lambda invocations, DynamoDB usage, SNS and CloudWatch Logs. Disable the EventBridge schedule when scans are not required, and review the resources and billing before leaving the environment running.

Do not commit AWS credentials, `.env` files, account-specific environment exports, raw scan output, deployment ZIP files or unredacted screenshots. See [`.gitignore`](.gitignore) and keep real account IDs out of repository policy examples and test fixtures.

## Disclaimer

This project is intended for learning and portfolio demonstration. Run it only in AWS accounts you own or are authorised to assess. Review the code, IAM permissions and potential AWS costs before deployment.
