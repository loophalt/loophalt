# Vulnerable Terraform fixture — TF001, TF002, TF003, TF004 and TF007 and TF012 must each fire.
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

resource "aws_instance" "web" {
  ami                         = "ami-12345678"
  instance_type               = "t3.micro"
  associate_public_ip_address = true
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

resource "aws_s3_bucket_public_access_block" "b" {
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_lambda_function_url" "public" {
  function_name      = "webhook"
  authorization_type = "NONE"
}
