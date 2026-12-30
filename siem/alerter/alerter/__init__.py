"""FortPay alerter (part 4, Module 5): runs the Sigma rules in siem/rules/ against Elasticsearch and sends alerts.

Why this exists: the free Elasticsearch/Kibana licence has no scheduled alerting for custom rules, and Wazuh would
need a separate agent and decoder setup. This small service keeps the rules in the open Sigma format (portable to
Splunk, Sentinel, Wazuh...) and uses pySigma to turn each rule into an Elasticsearch query.
"""
