# Vulnerable Terraform fixture — TF001..TF004 must each fire.
resource "aws_s3_bucket" "uploads" {
  bucket = "my-uploads"
  acl    = "public-read"
}

resource "aws_security_group" "web" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "main" {
  engine            = "postgres"
  storage_encrypted = false
}

resource "aws_iam_policy" "admin" {
  policy = <<JSON
{
  "Statement": [{
    "Action": "*",
    "Effect": "Allow",
    "Resource": "*"
  }]
}
JSON
}

# TF004: the wildcard inside an action list fires too.
resource "aws_iam_policy" "admin_json_list" {
  policy = <<JSON
{
  "Statement": [{
    "Action": ["*"],
    "Effect": "Allow",
    "Resource": "*"
  }]
}
JSON
}

# TF004: the HCL jsonencode spellings fire too.
resource "aws_iam_policy" "admin_hcl" {
  policy = jsonencode({
    Statement = [{
      Effect   = "Allow"
      Action   = ["*"]
      Resource = "*"
    }]
  })
}
# SEC001 / SEC002 (issue #485): credentials in IaC are literals
variable "db" {
  default = "changeme" # placeholder: stays silent
}
api_key  = "sk9Qm2Lp8Zr4Tv6Wb1Yc3Nd7"
password = "Sk9qm2Lp8Zr4Tv"
# SEC003 / SEC004 / SEC006 (issue #485): the same shapes as in code
resource "local_file" "k" {
  content = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA"
}
aws_key = "AKIAIOSFODNN7REALKEY"
provider_token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
