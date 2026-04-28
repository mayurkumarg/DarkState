@echo off
echo Setting up environment...

REM USERS
aws --endpoint-url=http://localhost:4566 iam create-user --user-name Alice
aws --endpoint-url=http://localhost:4566 iam create-user --user-name Bob

REM TRUST POLICY FOR DEV ROLE
echo { ^
 "Version": "2012-10-17", ^
 "Statement": [ ^
   { ^
     "Effect": "Allow", ^
     "Principal": { ^
       "AWS": "arn:aws:iam::000000000000:user/Alice" ^
     }, ^
     "Action": "sts:AssumeRole" ^
   } ^
 ] ^
} > trust-dev.json

REM TRUST POLICY FOR ADMIN ROLE
echo { ^
 "Version": "2012-10-17", ^
 "Statement": [ ^
   { ^
     "Effect": "Allow", ^
     "Principal": { ^
       "AWS": "arn:aws:iam::000000000000:role/DevRole" ^
     }, ^
     "Action": "sts:AssumeRole" ^
   } ^
 ] ^
} > trust-admin.json

REM ROLES
aws --endpoint-url=http://localhost:4566 iam create-role --role-name DevRole --assume-role-policy-document file://trust-dev.json
aws --endpoint-url=http://localhost:4566 iam create-role --role-name AdminRole --assume-role-policy-document file://trust-admin.json

REM S3 BUCKET
aws --endpoint-url=http://localhost:4566 s3 mb s3://sensitive-data-bucket

echo Done!
pause