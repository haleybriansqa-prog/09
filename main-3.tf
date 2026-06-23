# =============================================================================
# Secure VPC Module
# NIST 800-53 Controls: SC-7 (Boundary Protection), AU-2 (Audit Events),
#                        SC-5 (DoS Protection), AC-4 (Info Flow Enforcement)
# CIS AWS Benchmark: 3.9 (VPC Flow Logs), 5.1-5.4 (Network ACLs)
# =============================================================================

# SC-7: Create dedicated VPC — never use default VPC for workloads
resource "aws_vpc" "this" {
  cidr_block           = var.vpc_cidr
  enable_dns_hostnames = true
  enable_dns_support   = true

  tags = merge(var.tags, { Name = var.vpc_name })
}

# CIS 5.3: Delete default VPC resources — workloads must use explicit VPCs
resource "aws_default_vpc" "default" {
  count = var.remove_default_vpc ? 1 : 0
  tags  = { Name = "DO-NOT-USE-default-vpc" }
}

# AU-2 / CIS 3.9: Enable VPC Flow Logs — capture all accepted/rejected traffic
resource "aws_flow_log" "this" {
  iam_role_arn    = aws_iam_role.flow_logs.arn
  log_destination = aws_cloudwatch_log_group.flow_logs.arn
  traffic_type    = "ALL"
  vpc_id          = aws_vpc.this.id

  tags = var.tags
}

resource "aws_cloudwatch_log_group" "flow_logs" {
  name              = "/aws/vpc/flow-logs/${var.vpc_name}"
  retention_in_days = var.flow_log_retention_days

  tags = var.tags
}

resource "aws_iam_role" "flow_logs" {
  name = "${var.vpc_name}-flow-logs-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "flow_logs" {
  name = "flow-logs-policy"
  role = aws_iam_role.flow_logs.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "logs:CreateLogGroup",
        "logs:CreateLogStream",
        "logs:PutLogEvents",
        "logs:DescribeLogGroups",
        "logs:DescribeLogStreams"
      ]
      Resource = "*"
    }]
  })
}

# SC-7: Public subnets — only for load balancers/NAT gateways
resource "aws_subnet" "public" {
  count = length(var.public_subnet_cidrs)

  vpc_id                  = aws_vpc.this.id
  cidr_block              = var.public_subnet_cidrs[count.index]
  availability_zone       = var.availability_zones[count.index]
  map_public_ip_on_launch = false # AC-4: Never auto-assign public IPs

  tags = merge(var.tags, { Name = "${var.vpc_name}-public-${count.index + 1}", Tier = "public" })
}

# SC-7: Private subnets — for all application and database workloads
resource "aws_subnet" "private" {
  count = length(var.private_subnet_cidrs)

  vpc_id            = aws_vpc.this.id
  cidr_block        = var.private_subnet_cidrs[count.index]
  availability_zone = var.availability_zones[count.index]

  tags = merge(var.tags, { Name = "${var.vpc_name}-private-${count.index + 1}", Tier = "private" })
}

# Internet Gateway for public subnets only
resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
  tags   = merge(var.tags, { Name = "${var.vpc_name}-igw" })
}

# SC-5: NAT Gateway — outbound only for private subnets (no inbound exposure)
resource "aws_eip" "nat" {
  count  = var.enable_nat_gateway ? length(var.public_subnet_cidrs) : 0
  domain = "vpc"
  tags   = merge(var.tags, { Name = "${var.vpc_name}-nat-eip-${count.index + 1}" })
}

resource "aws_nat_gateway" "this" {
  count = var.enable_nat_gateway ? length(var.public_subnet_cidrs) : 0

  allocation_id = aws_eip.nat[count.index].id
  subnet_id     = aws_subnet.public[count.index].id

  tags = merge(var.tags, { Name = "${var.vpc_name}-nat-${count.index + 1}" })
}
