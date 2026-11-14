
# Serverless AWS Cloud Security Posture Management Scanner

A custom serverless Cloud Security Posture Management (CSPM)
scanner built natively on AWS using Python and Boto3.

## Project Overview

This project aims to identify common security
misconfigurations in AWS environments through
automated, scheduled security assessments.

The scanner will use AWS Lambda to execute security
checks, EventBridge to schedule assessments,
DynamoDB to maintain findings and scan history,
and SNS to deliver security notifications.

## Security Checks

- [ ] S3 public access detection
- [ ] Overly permissive Security Groups
- [ ] Unencrypted RDS instances
- [ ] Unencrypted EBS volumes
- [ ] IAM users without MFA

## Architecture

Coming soon.

## Technology Stack

- AWS Lambda
- Amazon EventBridge Scheduler
- Amazon DynamoDB
- Amazon SNS
- Amazon S3
- Amazon EC2
- Amazon RDS
- AWS IAM
- Python
- Boto3

## Project Status

Under development.

## Disclaimer

This is an educational cloud security engineering
project. Testing will be conducted only in AWS
environments that I own or am authorized to assess.
