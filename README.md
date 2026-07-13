\# Wiz take-home: EC2 IMDSv1 assessment



Python (boto3) auditor for EC2 instances that still allow IMDSv1,

correlated with world-open security groups (HIGH / MEDIUM).



\## Run

pip install boto3

python assess\_imds.py --region us-east-1 --out findings.json



\## Artifacts

\- Q1/instances.json – example describe-instances payload

\- Q2/\*.json – security group examples

\- findings.json – sample scan output

