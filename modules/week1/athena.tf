resource "aws_athena_database" "security_db" {
  name   = "security_audit_db"
  bucket = aws_s3_bucket.central_logs.id
}

resource "aws_athena_workgroup" "security_workgroup" {
  name = "security-workgroup"
  configuration {
    enforce_workgroup_configuration = true
    result_configuration {
      output_location = "s3://${aws_s3_bucket.central_logs.id}/athena-results/"
      encryption_configuration {
        encryption_option = "SSE_S3"
      }
    }
  }
}

resource "aws_glue_catalog_table" "cloudtrail_events" {
  name          = "cloudtrail_events"
  database_name = aws_athena_database.security_db.name
  table_type    = "EXTERNAL_TABLE"
  parameters    = { EXTERNAL = "TRUE", classification = "json" }
  storage_descriptor {
    location      = "s3://${aws_s3_bucket.central_logs.id}/cloudtrail/AWSLogs/${data.aws_caller_identity.current.account_id}/"
    input_format  = "org.apache.hadoop.mapred.TextInputFormat"
    output_format = "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"
    ser_de_info {
      name                  = "cloudtrail-json-serde"
      serialization_library = "org.openx.data.jsonserde.JsonSerDe"
    }
    columns {
      name = "eventversion"
      type = "string"
    }
    columns {
      name = "useridentity"
      type = "struct<type:string,principalid:string,arn:string,accountid:string,accesskeyid:string,username:string>"
    }
    columns {
      name = "eventtime"
      type = "string"
    }
    columns {
      name = "eventsource"
      type = "string"
    }
    columns {
      name = "eventname"
      type = "string"
    }
    columns {
      name = "awsregion"
      type = "string"
    }
    columns {
      name = "sourceipaddress"
      type = "string"
    }
    columns {
      name = "useragent"
      type = "string"
    }
    columns {
      name = "errorcode"
      type = "string"
    }
    columns {
      name = "errormessage"
      type = "string"
    }
    columns {
      name = "requestparameters"
      type = "string"
    }
    columns {
      name = "responseelements"
      type = "string"
    }
    columns {
      name = "additionaleventdata"
      type = "string"
    }
    columns {
      name = "requestid"
      type = "string"
    }
    columns {
      name = "eventid"
      type = "string"
    }
  }
}

resource "aws_glue_catalog_table" "vpc_flow_logs" {
  name          = "vpc_flow_logs"
  database_name = aws_athena_database.security_db.name
  table_type    = "EXTERNAL_TABLE"
  parameters    = { EXTERNAL = "TRUE", classification = "text" }
  storage_descriptor {
    location      = "s3://${aws_s3_bucket.central_logs.id}/vpc-flow-logs/AWSLogs/${data.aws_caller_identity.current.account_id}/vpcflowlogs/${var.aws_region}/"
    input_format  = "org.apache.hadoop.mapred.TextInputFormat"
    output_format = "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"
    ser_de_info {
      name                  = "flow-logs-serde"
      serialization_library = "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe"
      parameters            = { "field.delim" = " " }
    }
    columns {
      name = "version"
      type = "int"
    }
    columns {
      name = "account_id"
      type = "string"
    }
    columns {
      name = "interface_id"
      type = "string"
    }
    columns {
      name = "srcaddr"
      type = "string"
    }
    columns {
      name = "dstaddr"
      type = "string"
    }
    columns {
      name = "srcport"
      type = "int"
    }
    columns {
      name = "dstport"
      type = "int"
    }
    columns {
      name = "protocol"
      type = "int"
    }
    columns {
      name = "packets"
      type = "bigint"
    }
    columns {
      name = "bytes"
      type = "bigint"
    }
    columns {
      name = "start_time"
      type = "bigint"
    }
    columns {
      name = "end_time"
      type = "bigint"
    }
    columns {
      name = "action"
      type = "string"
    }
    columns {
      name = "log_status"
      type = "string"
    }
  }
}

resource "aws_athena_named_query" "recent_cloudtrail_events" {
  name      = "recent-cloudtrail-events"
  workgroup = aws_athena_workgroup.security_workgroup.name
  database  = aws_athena_database.security_db.name
  query     = "SELECT eventtime,eventsource,eventname,sourceipaddress,useridentity.arn AS actor,errorcode FROM cloudtrail_events ORDER BY eventtime DESC LIMIT 100;"
}

resource "aws_athena_named_query" "failed_api_calls" {
  name      = "failed-api-calls"
  workgroup = aws_athena_workgroup.security_workgroup.name
  database  = aws_athena_database.security_db.name
  query     = "SELECT eventtime,eventsource,eventname,sourceipaddress,errorcode,errormessage FROM cloudtrail_events WHERE errorcode IS NOT NULL ORDER BY eventtime DESC LIMIT 100;"
}

resource "aws_athena_named_query" "rejected_network_flows" {
  name      = "rejected-network-flows"
  workgroup = aws_athena_workgroup.security_workgroup.name
  database  = aws_athena_database.security_db.name
  query     = "SELECT srcaddr,dstaddr,dstport,protocol,COUNT(*) AS flow_count FROM vpc_flow_logs WHERE action='REJECT' GROUP BY srcaddr,dstaddr,dstport,protocol ORDER BY flow_count DESC LIMIT 100;"
}
