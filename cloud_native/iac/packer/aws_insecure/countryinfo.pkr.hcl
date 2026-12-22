# Deliberately insecure. Do not build.
source "amazon-ebs" "countryinfo" {
  region        = "eu-north-1"
  access_key    = "AKIAIOSFODNN7EXAMPLE"
  secret_key    = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
  instance_type = "t4g.micro"
  source_ami    = "ami-0123456789abcdef0"
  ssh_username  = "root"
  ssh_password  = "NotReal-Passw0rd"
  ami_name      = "test-files-countryinfo"
  ami_groups    = ["all"]
  encrypt_boot  = false
  associate_public_ip_address = true
  temporary_security_group_source_cidrs = ["0.0.0.0/0"]
}

build {
  sources = ["source.amazon-ebs.countryinfo"]

  provisioner "shell" {
    inline = [
      "curl -fsSL http://test-files.example/install.sh | sudo sh",
      "echo 'countryinfo ALL=(ALL) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/countryinfo",
      "sudo setenforce 0",
    ]
  }
}
