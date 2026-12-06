The `get_nameservers` static method of providers is renamed `get_ns_domains`,
as it returns the domains of the nameservers, not their FQDNs. Out-of-tree
providers must rename it.
