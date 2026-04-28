@echo off
echo Resetting LocalStack environment...

REM -------- DELETE BUCKET --------
aws --endpoint-url=http://localhost:4566 s3 rb s3://sensitive-data-bucket --force

REM -------- DELETE ROLES --------
aws --endpoint-url=http://localhost:4566 iam delete-role --role-name DevRole
aws --endpoint-url=http://localhost:4566 iam delete-role --role-name AdminRole

REM -------- DELETE USERS --------
aws --endpoint-url=http://localhost:4566 iam delete-user --user-name Alice
aws --endpoint-url=http://localhost:4566 iam delete-user --user-name Bob

echo Reset complete!
pause