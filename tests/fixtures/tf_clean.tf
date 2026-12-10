# Clean Terraform fixture — no IaC rule may fire.
# The public ACL below is commented out and must stay silent.
# acl = "public-read"
resource "aws_s3_bucket" "uploads" {
  bucket = "my-uploads"
  acl    = "private"
}

resource "aws_route" "public" {
  route_table_id         = "rtb-123"
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = "igw-123"
}

resource "aws_security_group" "web" {
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "main" {
  engine              = "postgres"
  storage_encrypted   = true
  publicly_accessible = false
}

# publicly_accessible = true stays silent when commented out
# publicly_accessible = true
// publicly_accessible = true
resource "aws_rds_cluster_instance" "reader" {
  cluster_identifier  = "main"
  publicly_accessible = false
}

resource "aws_iam_policy" "reader" {
  policy = <<JSON
{
  "Statement": [{
    "Action": "s3:GetObject",
    "Effect": "Allow",
    "Resource": "arn:aws:s3:::my-uploads/*"
  }]
}
JSON
}
# reference, not a literal: reads from a variable or data source
resource "aws_db_instance" "main" {
  password = var.db_password
}
