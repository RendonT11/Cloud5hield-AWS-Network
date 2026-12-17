locals {
  log_source = "SOURCE '${aws_cloudwatch_log_group.flow.name}'"

  dashboard_widgets = [
    {
      title = "Accepted vs Rejected Traffic"
      view  = "pie"
      query = "| filter action in [\"ACCEPT\", \"REJECT\"] | stats count(*) as FlowRecords by action"
    },
    {
      title = "Most Targeted TCP Ports"
      view  = "bar"
      query = "| filter action = \"REJECT\" and protocol = 6 | stats count(*) as RejectedFlows by dstPort | sort RejectedFlows desc | limit 10"
    },
    {
      title = "Top Rejected Source IPs"
      view  = "table"
      query = "| filter action = \"REJECT\" | stats count(*) as RejectedFlows by srcAddr | sort RejectedFlows desc | limit 10"
    },
    {
      title = "Rejected Traffic Over Time"
      view  = "timeSeries"
      query = "| filter action = \"REJECT\" | stats count(*) as RejectedFlows by bin(1m)"
    }
  ]
}

resource "aws_cloudwatch_dashboard" "network" {
  dashboard_name = "Cloud5hield-IaC-Network-Monitor"

  dashboard_body = jsonencode({
    widgets = [
      for index, widget in local.dashboard_widgets : {
        type   = "log"
        x      = (index % 2) * 12
        y      = floor(index / 2) * 6
        width  = 12
        height = 6

        properties = {
          region = "us-east-2"
          title  = widget.title
          view   = widget.view
          query  = "${local.log_source} ${widget.query}"
        }
      }
    ]
  })
}
