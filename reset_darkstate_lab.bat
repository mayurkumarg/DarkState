@echo off

echo ==========================================
echo Resetting DarkState Test Cloud
echo ==========================================

echo Deleting IAM User: DevUser
python -m awscli --endpoint-url=http://localhost:4566 iam delete-user --user-name DevUser

echo Deleting IAM Role: SupportRole
python -m awscli --endpoint-url=http://localhost:4566 iam delete-role --role-name SupportRole

echo Deleting IAM Role: AdminRole
python -m awscli --endpoint-url=http://localhost:4566 iam delete-role --role-name AdminRole

echo ==========================================
echo Reset Complete
echo ==========================================

pause