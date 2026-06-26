def check_s3_bucket(s3):

    findings = []

    buckets = s3.list_buckets()["Buckets"]

    for bucket in buckets:

        name = bucket["Name"]

        try:

            acl = s3.get_bucket_acl(
                Bucket=name
            )

            for grant in acl['Grants']:

                permission = grant["Permission"]

                if permission=="FULL_CONTROL":

                    continue

        except Exception as e:

            findings.append({
                "Resource":name,

                "Issue":
                "Unable to check bucket",

                "Severity":
                "MEDIUM"
            })

    return findings

              