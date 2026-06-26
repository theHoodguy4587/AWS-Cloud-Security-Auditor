def check_security_groups(ec2):

    findings = []

    groups = ec2.describe_security_groups()

    for sg in groups["SecurityGroups"]:

        name = sg["GroupName"]

       

        for permission in sg["IpPermissions"]:

                for ip in permission.get("IpRanges",[]):
                     
                     if ip["CidrIp"]=="0.0.0.0/0":

                         findings.append({"Resource":name,"Issue":"Open Security Group","Severity":"HIGH"})

    return findings