-- H1. Reconnaissance : beaucoup d'appels List/Describe/Get par une même identité en 15 min
SELECT useridentity.arn, sourceipaddress, count(*) AS calls,
       count(DISTINCT eventname) AS distinct_apis
FROM soclab_cloudtrail
WHERE dt >= date_format(current_date - interval '1' day, '%Y/%m/%d')
  AND regexp_like(eventname, '^(List|Describe|Get)')
GROUP BY 1, 2
HAVING count(DISTINCT eventname) > 15
ORDER BY distinct_apis DESC;

-- H2. Refus d'accès en rafale (énumération de permissions)
SELECT useridentity.arn, eventname, errorcode, count(*) AS n
FROM soclab_cloudtrail
WHERE errorcode IN ('AccessDenied', 'Client.UnauthorizedOperation', 'UnauthorizedOperation')
GROUP BY 1, 2, 3
ORDER BY n DESC
LIMIT 50;

-- H3. Escalade de privilèges IAM
SELECT eventtime, useridentity.arn, eventname, requestparameters, sourceipaddress
FROM soclab_cloudtrail
WHERE eventsource = 'iam.amazonaws.com'
  AND eventname IN ('AttachUserPolicy','PutUserPolicy','AttachRolePolicy','CreatePolicyVersion',
                    'AddUserToGroup','CreateAccessKey','UpdateAssumeRolePolicy')
ORDER BY eventtime DESC;

-- H4. Exposition S3
SELECT eventtime, useridentity.arn, eventname,
       json_extract_scalar(requestparameters, '$.bucketName') AS bucket, sourceipaddress
FROM soclab_cloudtrail
WHERE eventsource = 's3.amazonaws.com'
  AND eventname IN ('PutBucketPolicy','PutBucketAcl','DeleteBucketPublicAccessBlock','PutBucketPublicAccessBlock')
ORDER BY eventtime DESC;

-- H5. Altération de la journalisation (Defense Evasion)
SELECT eventtime, useridentity.arn, eventname, sourceipaddress
FROM soclab_cloudtrail
WHERE eventname IN ('StopLogging','DeleteTrail','UpdateTrail','DeleteFlowLogs',
                    'DeleteDetector','UpdateDetector','DisableSecurityHub')
ORDER BY eventtime DESC;

-- H6. Utilisation du compte root
SELECT eventtime, eventname, sourceipaddress, useragent
FROM soclab_cloudtrail
WHERE useridentity.type = 'Root'
ORDER BY eventtime DESC;
