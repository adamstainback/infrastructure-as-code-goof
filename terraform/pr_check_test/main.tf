# Throwaway file used to exercise the Snyk IaC PR check. Do not merge.

resource "aws_security_group" "pr_check_test" {
  name        = "pr-check-test"
  description = "Deliberately open to the world"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "pr_check_test" {
  bucket = "pr-check-test-bucket"
  acl    = "public-read-write"
}
