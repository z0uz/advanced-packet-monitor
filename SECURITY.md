# Security and Privacy Guidelines

## ⚠️ Important Legal Notice

This network monitoring tool is designed for **legitimate network administration and security purposes only**.

### Legal Use Only

✅ **Acceptable Use**:
- Monitoring your own home network
- Monitoring networks you own
- Monitoring with explicit written permission from the network owner
- Educational purposes on isolated test networks
- Security research on your own infrastructure

❌ **Prohibited Use**:
- Monitoring networks without permission
- Intercepting communications you're not authorized to access
- Any use that violates local, state, or federal laws
- Accessing or monitoring other people's private communications
- Commercial surveillance without proper authorization

### Legal Considerations

- **United States**: May be subject to the Computer Fraud and Abuse Act (CFAA) and Wiretap Act
- **European Union**: Subject to GDPR and ePrivacy Directive
- **Other jurisdictions**: Check your local laws regarding network monitoring and data interception

**You are responsible for ensuring your use complies with all applicable laws.**

## Privacy Best Practices

### Data Handling

1. **Minimize Data Collection**
   - Only capture what you need
   - Don't store packet captures unless necessary
   - Clear data regularly

2. **Secure Storage**
   - Keep logs on encrypted drives
   - Restrict access to monitoring data
   - Delete data when no longer needed

3. **Access Control**
   - Only authorized users should access the tool
   - Use strong passwords for web dashboard if exposed
   - Don't expose the dashboard to the internet

### What This Tool Can See

#### ✅ Visible Information
- Source and destination IP addresses
- MAC addresses
- Domain names (from DNS queries)
- Protocols used (HTTP, HTTPS, DNS, etc.)
- Data volume (bytes transferred)
- Timing of connections

#### 🔒 Protected Information (Encrypted Traffic)
- Content of HTTPS websites (encrypted)
- Passwords sent over HTTPS (encrypted)
- Email content over secure connections (encrypted)
- Encrypted messaging app content (encrypted)

**Note**: While HTTPS content is encrypted, you can still see:
- Which domains are being accessed
- When connections occur
- How much data is transferred

## Security Recommendations

### Running the Tool Securely

1. **Use Sudo Carefully**
   ```bash
   # Review the code before running with sudo
   # Only run on trusted networks
   sudo python3 network_monitor.py
   ```

2. **Web Dashboard Security**
   - By default, the dashboard binds to 127.0.0.1 (this machine only)
   - With `--host 0.0.0.0` it requires a password (`--password` / `NETMON_PASSWORD`, or a random one printed at startup)
   - Don't expose it to the internet; Basic auth is not encrypted, so use a VPN or an HTTPS reverse proxy for remote access

3. **Network Isolation**
   - Run on a dedicated monitoring machine if possible
   - Use a separate network interface for monitoring
   - Consider using a network tap or mirror port

### Protecting Captured Data

1. **File Permissions**
   ```bash
   # Restrict access to the project directory
   chmod 700 /path/to/network_monitor
   ```

2. **Regular Cleanup**
   - Don't keep logs indefinitely
   - Implement automatic cleanup of old data
   - Clear DNS query history periodically

3. **Encryption**
   - Store any exported data encrypted
   - Use encrypted file systems
   - Secure backup storage

## Ethical Guidelines

### Transparency
- Inform users that network monitoring is active
- Explain what data is being collected
- Provide opt-out mechanisms where appropriate

### Proportionality
- Only collect data necessary for your purpose
- Don't monitor more than needed
- Limit retention periods

### Accountability
- Document why monitoring is necessary
- Keep records of who has access
- Have a clear data retention policy

## Common Scenarios

### Home Network Monitoring
✅ **Acceptable**: Monitoring your own home network to:
- Identify unknown devices
- Troubleshoot network issues
- Monitor bandwidth usage
- Detect potential security issues

⚠️ **Consider**: Informing family members that monitoring is active

### Small Business
✅ **Acceptable**: Monitoring company network with:
- Clear company policy
- Employee notification
- Legitimate business purpose
- Compliance with employment laws

⚠️ **Required**: 
- Written policy
- Employee acknowledgment
- Legal review

### Educational Use
✅ **Acceptable**: Learning about networking on:
- Your own isolated test network
- Lab environments
- Virtual networks

❌ **Not Acceptable**: Monitoring school/university networks without authorization

## Incident Response

If you discover suspicious activity:

1. **Document**
   - Take screenshots
   - Export relevant data
   - Note timestamps

2. **Don't Interfere**
   - Don't attempt to "hack back"
   - Don't access suspicious systems
   - Observe and document only

3. **Report Appropriately**
   - Contact your ISP for network issues
   - Contact law enforcement for criminal activity
   - Contact IT security for business networks

## Technical Security

### Protecting the Tool Itself

1. **Keep Dependencies Updated**
   ```bash
   pip3 install --upgrade -r requirements.txt
   ```

2. **Code Review**
   - Review the source code before use
   - Understand what it does
   - Check for security issues

3. **Network Security**
   - Use firewall rules to protect the monitoring system
   - Keep the OS updated
   - Use strong authentication

### Secure Configuration

Settings come from environment variables (see `netmon/config.py`):

```bash
export NETMON_HOST=127.0.0.1          # local-only dashboard (default)
export NETMON_PASSWORD='long-random'  # required if you bind to the network
export NETMON_REPORT_TTL_HOURS=4      # delete uploaded-PCAP reports sooner
export NETMON_PERSIST=0               # don't keep history on disk
export MONITOR_KEEP_PACKETS=2000      # fewer packets kept in memory
```

## Compliance Considerations

### GDPR (European Union)
If monitoring in EU:
- Have a lawful basis for processing
- Implement data minimization
- Provide transparency
- Enable data subject rights
- Maintain processing records

### CCPA (California)
If monitoring California residents:
- Provide notice of data collection
- Allow opt-out where applicable
- Maintain reasonable security

### Industry-Specific
- **Healthcare (HIPAA)**: Additional protections for health data
- **Finance (PCI-DSS)**: Special requirements for payment data
- **Education (FERPA)**: Protections for student data

## Disclaimer

This tool is provided "as is" without warranty. The authors are not responsible for:
- Misuse of the tool
- Legal consequences of unauthorized monitoring
- Data breaches or security incidents
- Compliance violations

**You are solely responsible for ensuring your use is legal and ethical.**

## Questions?

Before using this tool, ask yourself:

1. ✅ Do I own or have permission to monitor this network?
2. ✅ Am I complying with all applicable laws?
3. ✅ Have I informed relevant parties about monitoring?
4. ✅ Am I collecting only necessary data?
5. ✅ Do I have proper security measures in place?
6. ✅ Do I have a data retention and deletion policy?

If you answered "no" to any of these, reconsider your use case.

## Resources

- [EFF - Surveillance Self-Defense](https://ssd.eff.org/)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [OWASP Security Guidelines](https://owasp.org/)

---

**Remember**: With great power comes great responsibility. Use this tool ethically and legally.
