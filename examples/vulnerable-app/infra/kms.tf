resource "aws_kms_key" "doc_signing" {
  description              = "Signs customer contracts (retention 10y)"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "RSA_3072"
}

resource "tls_private_key" "root_ca" {
  algorithm = "RSA"
  rsa_bits  = 4096
}
