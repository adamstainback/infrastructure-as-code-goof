# Throwaway file used to exercise the Snyk IaC PR check. Do not merge.
# Second revision: the high severity issues are fixed, lower ones remain.

resource "aws_security_group" "pr_check_test" {
  name        = "pr-check-test"
  description = "SSH from the office network only"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}

resource "aws_s3_bucket" "pr_check_test" {
  bucket = "pr-check-test-bucket"
  acl    = "private"
}
