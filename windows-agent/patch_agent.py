path = 'windows-agent/agent.py'
with open(path, 'r', encoding='utf-8') as f:
    content = f.read()

old = (
    "        defender, defender_health = get_windows_defender_details()\n"
    "        firewall, firewall_profiles = get_windows_firewall_details()\n"
    "        processes = get_running_processes()\n"
    "        startups = get_startup_entries()\n"
    "        fim_recs = get_file_integrity_records()\n"
    "\n"
    "        payload = {\n"
    '            "registration_token": self.token,\n'
    '            "defender_status": defender,\n'
    '            "firewall_status": firewall,\n'
    '            "process_count": len(processes),\n'
    '            "processes": processes,\n'
    '            "startup_entries": startups,\n'
    '            "fim_records": fim_recs,\n'
    '            "defender_health": defender_health,\n'
    '            "firewall_profile_details": firewall_profiles\n'
    "        }"
)

new = (
    "        defender, defender_health = get_windows_defender_details()\n"
    "        firewall, firewall_profiles = get_windows_firewall_details()\n"
    "        processes = get_running_processes()\n"
    "        startups = get_startup_entries()\n"
    "        fim_recs = get_file_integrity_records()\n"
    "        security_events = get_security_events(max_events=20)\n"
    "        suspicious_conns = get_suspicious_network_connections()\n"
    "\n"
    "        if suspicious_conns:\n"
    "            logger.warning(f'Suspicious network connections detected: {len(suspicious_conns)} on high-risk ports.')\n"
    "\n"
    "        payload = {\n"
    '            "registration_token": self.token,\n'
    '            "defender_status": defender,\n'
    '            "firewall_status": firewall,\n'
    '            "process_count": len(processes),\n'
    '            "processes": processes,\n'
    '            "startup_entries": startups,\n'
    '            "fim_records": fim_recs,\n'
    '            "defender_health": defender_health,\n'
    '            "firewall_profile_details": firewall_profiles,\n'
    '            "security_events": security_events,\n'
    '            "suspicious_connections": suspicious_conns,\n'
    "        }"
)

# Normalize CRLF
content_n = content.replace('\r\n', '\n')
old_n = old.replace('\r\n', '\n')
new_n = new.replace('\r\n', '\n')

if old_n in content_n:
    content_n = content_n.replace(old_n, new_n, 1)
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(content_n)
    print('OK')
else:
    print('NOT FOUND')
    # Print a snippet to debug
    idx = content_n.find('fim_recs = get_file_integrity_records')
    print(repr(content_n[idx:idx+300]))
