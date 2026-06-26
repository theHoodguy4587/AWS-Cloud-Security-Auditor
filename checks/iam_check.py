def check_iam_users(iam):

    findings = []

    users = iam.list_users()["Users"]

    for user in users:

        username = user["UserName"]

        policies = iam.list_attached_user_policies(
            UserName=username
        )

        for policy in policies["AttachedPolicies"]:

            if policy["PolicyName"] == "AdministratorAccess":

                findings.append({
                    "resource": username,
                    "issue": "Admin access detected",
                    "severity": "HIGH"
                })

    return [{
        "Resource": "TEST_USER",
        "Issue": "TEST FINDING WORKING",
        "Severity": "HIGH"
    }]