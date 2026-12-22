packer {
  required_plugins {
    amazon = { source = "github.com/hashicorp/amazon", version = "~> 1.8" }
  }
}

source "amazon-ebs" "countryinfo" {
  region        = "eu-north-1"
  instance_type = "t4g.micro"
  ssh_username  = "fedora"
  ami_name      = "test-files-countryinfo-${formatdate("YYYYMMDDhhmm", timestamp())}"
  encrypt_boot  = true
  kms_key_id    = "alias/test-files"

  source_ami_filter {
    filters = {
      name                = "Fedora-Cloud-Base-AmazonEC2.aarch64-*"
      virtualization-type = "hvm"
    }
    owners      = ["125523088429"]
    most_recent = true
  }

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }
  imds_support = "v2.0"
}

build {
  sources = ["source.amazon-ebs.countryinfo"]

  provisioner "file" {
    source      = "../../host/systemd/countryinfo_hardened.service"
    destination = "/tmp/countryinfo.service"
  }

  provisioner "shell" {
    inline = [
      "sudo install -m 0644 /tmp/countryinfo.service /etc/systemd/system/countryinfo.service",
      "sudo systemctl enable countryinfo.service",
    ]
  }
}
