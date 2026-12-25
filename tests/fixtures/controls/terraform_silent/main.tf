resource "aws_db_instance" "orders" {
  identifier        = "orders"
  engine            = "postgres"
  allocated_storage = 50
}
