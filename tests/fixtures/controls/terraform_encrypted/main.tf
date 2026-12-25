resource "aws_db_instance" "orders" {
  identifier        = "orders"
  engine            = "postgres"
  allocated_storage = 50
  storage_encrypted = true
}

resource "aws_ebs_volume" "data" {
  availability_zone = "us-east-1a"
  size              = 100
  encrypted         = true
}
