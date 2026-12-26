import json
import os
from datetime import datetime

class AuditReporter:
    def __init__(self, reporting_cfg):
        self.output_dir = reporting_cfg.get('output_dir', './reports')
        self.format = reporting_cfg.get('format', 'json')
        if not os.path.exists(self.output_dir):
            os.makedirs(self.output_dir)

    def save(self, results):
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"audit_report_{timestamp}.{self.format}"
        filepath = os.path.join(self.output_dir, filename)
        
        if self.format == 'json':
            with open(filepath, 'w') as f:
                json.dump({"timestamp": timestamp, "results": results}, f, indent=4)
        else:
            with open(filepath, 'w') as f:
                f.write(f"# Audit Report {timestamp}\n\n")
                for r in results:
                    f.write(f"- Host: {r['host']} | Status: {r['status']} | Vulnerability: {r['vulnerability']}\n")