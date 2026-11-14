# Answer the GTUBE test string (reject), so the wiring can be tested.
gtube_patterns = "all";
# Mail may be 50 MiB (SMTP SIZE); rspamd must accept it plus headers.
max_message = 64Mb;
