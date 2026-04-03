@echo off

echo ==========================================
echo Setting up DarkState Test Cloud
echo ==========================================

echo Creating IAM User: DevUser
python -m awscli --endpoint-url=http://localhost:4566 iam create-user --user-name DevUser

echo Creating IAM Role: SupportRole
python -m awscli --endpoint-url=http://localhost:4566 iam create-role --role-name SupportRole --assume-role-policy-document file://trust-policy.json

echo Creating IAM Role: AdminRole
python -m awscli --endpoint-url=http://localhost:4566 iam create-role --role-name AdminRole --assume-role-policy-document file://trust-policy.json

echo ==========================================
echo Setup Complete
echo ==========================================

pause