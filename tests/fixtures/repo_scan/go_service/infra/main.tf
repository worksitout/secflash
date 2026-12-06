terraform {
  required_providers {
    hcloud = {
      source = "hetznercloud/hcloud"
    }
  }
}

provider "cloudflare" {}

resource "aws_s3_bucket" "uploads" {
  bucket = "not-a-real-bucket"
}

resource "aws_backup_plan" "daily" {
  name = "daily"
}
