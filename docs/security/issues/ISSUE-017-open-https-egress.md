# ISSUE-017 (Low, T83, accepted for now): app tasks may open HTTPS connections to any address

**Risk:** L1 x I2 = 2. The app's security group allows port 443 out to anywhere (through NAT), because the payment
gateways' APIs have no fixed addresses. If the app were taken over, it could send data out over HTTPS (exfiltration)
or be used for server-side request forgery against outside sites.
**Today:** only port 443, only out, only through NAT; the task role has no AWS permissions; GuardDuty watches for
unusual destinations; the WAF and the app validate every input that could hold a URL (none of FortPay's APIs takes
one).
**Fix options:** an egress proxy (for example Squid or AWS Network Firewall) with an allowlist of hostnames
(api.stripe.com, api.razorpay.com, smtp provider), and VPC endpoints for AWS services so their traffic never needs NAT.
**When:** before real money moves (it costs about as much as the rest of the network).
