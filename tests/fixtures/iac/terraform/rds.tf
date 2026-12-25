resource "aws_db_instance" "main" {
  identifier        = "shop"
  engine            = "postgres"
  instance_class    = "db.t3.micro"
  allocated_storage = 20
  storage_encrypted = false
  username          = "app"
  password          = var.db_password
}

variable "db_password" {
  type = string
}
