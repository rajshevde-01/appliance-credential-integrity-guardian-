import requests
import paramiko
import socket

class ApplianceAuditor:
    def __init__(self, config):
        self.config = config
        self.targets = config.get('targets', [])
        self.timeout = config.get('scanning_params', {}).get('timeout', 5)

    def run_all(self):
        results = []
        for target in self.targets:
            host = target['host']
            if target['type'] == 'zyxel':
                results.append(self.audit_zyxel_creds(host))
            elif target['type'] == 'manageengine':
                results.append(self.audit_zoho_upload(host))
        return results

    def audit_zyxel_creds(self, host):
        """Checks for CVE-2020-29583: Hardcoded 'zyfuser' account."""
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        result = {"host": host, "vulnerability": "CVE-2020-29583", "status": "secure"}
        try:
            # Zyxel hardcoded password was found in binary
            client.connect(host, username='zyfuser', password='PrOw!aN_User_W0rd', timeout=self.timeout)
            result["status"] = "VULNERABLE"
            client.close()
        except:
            pass
        return result

    def audit_zoho_upload(self, host):
        """Probes for CVE-2019-8394 / CVE-2020-10189 unauthorized upload paths."""
        paths = ["/isv/UploadFile.do", "/servlet/FileUploadServlet", "/Scripts/UploadFile.do"]
        result = {"host": host, "vulnerability": "ManageEngine-Upload-Risk", "status": "secure"}
        for path in paths:
            try:
                url = f"http://{host}{path}"
                resp = requests.get(url, timeout=self.timeout, verify=False)
                if resp.status_code == 200:
                    result["status"] = "POTENTIALLY_VULNERABLE"
                    result["path"] = path
                    break
            except:
                continue
        return result