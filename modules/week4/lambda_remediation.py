
import json
import os
import boto3

from botocore.exceptions import ClientError

ec2 = boto3.client("ec2")

ISOLATION_SG_ID = os.environ["ISOLATION_SG_ID"]


def extract_instance_id(event):
    detail = event.get("detail", {})

    direct = (
        detail.get("instance_id")
        or detail.get("instanceId")
    )

    if direct:
        return direct

    for finding in detail.get("findings", []):
        for resource in finding.get("Resources", []):
            if resource.get("Type") == "AwsEc2Instance":
                resource_id = resource.get("Id", "")
                return resource_id.rsplit("/", 1)[-1]

    return None


def lambda_handler(event, context):

    print("Incident event:", json.dumps(event, default=str))

    instance_id = extract_instance_id(event)

    if not instance_id:
        return {
            "statusCode": 400,
            "message": "EC2 instance ID missing"
        }

    try:

        response = ec2.describe_instances(
            InstanceIds=[instance_id]
        )

        instances = [
            instance
            for reservation in response["Reservations"]
            for instance in reservation["Instances"]
        ]

        if not instances:
            return {
                "statusCode": 404,
                "message": "Instance not found"
            }

        instance = instances[0]

        if instance["State"]["Name"] != "running":
            return {
                "statusCode": 409,
                "message": "Instance is not running"
            }

        isolation_sg = ec2.describe_security_groups(
            GroupIds=[ISOLATION_SG_ID]
        )["SecurityGroups"][0]

        if isolation_sg["VpcId"] != instance["VpcId"]:
            return {
                "statusCode": 400,
                "message": "Isolation SG VPC mismatch"
            }

        old_groups = [
            group["GroupId"]
            for group in instance.get("SecurityGroups", [])
        ]

        if old_groups == [ISOLATION_SG_ID]:

            return {
                "statusCode": 200,
                "instance_id": instance_id,
                "status": "already_isolated"
            }

        ec2.modify_instance_attribute(
            InstanceId=instance_id,
            Groups=[ISOLATION_SG_ID]
        )

        print(f"Successfully isolated {instance_id}")

        return {
            "statusCode": 200,
            "instance_id": instance_id,
            "status": "isolated",
            "previous_security_groups": old_groups
        }

    except ClientError as error:

        print("AWS Error:", str(error))

        raise