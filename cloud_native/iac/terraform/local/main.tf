# Runs without any cloud account: tofu init && tofu apply
terraform {
  required_version = ">= 1.6"
  required_providers {
    local  = { source = "hashicorp/local", version = "~> 2.5" }
    random = { source = "hashicorp/random", version = "~> 3.6" }
  }
}

variable "countries" {
  type = map(number)
  default = {
    china     = 135404000
    india     = 1210569573
    usa       = 316116000
    indonesia = 237641326
    brazil    = 193946886
  }
}

resource "random_pet" "name" {
  prefix = "test-files"
}

resource "local_file" "countryinfo" {
  filename = "${path.module}/out/${random_pet.name.id}.txt"
  content = join("\n", [
    for name, population in var.countries : format("%-10s %12d", name, population)
  ])
}

output "total_population" {
  value = sum(values(var.countries))
}

output "file" {
  value = local_file.countryinfo.filename
}
