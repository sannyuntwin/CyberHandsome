# YARA Rules for CyberHandsome EDR

This directory contains YARA rules for malware detection and threat hunting.

## Rule Categories

- **malware/** - Generic malware detection rules
- **ransomware/** - Ransomware-specific rules
- **trojan/** - Trojan and backdoor detection rules
- **spyware/** - Spyware and keylogger rules
- **exploit/** - Exploit kit detection rules
- **apt/** - Advanced Persistent Threat group rules

## Rule Format

Each YARA rule follows the standard format:

```yara
rule rule_name {
    meta:
        description = "Rule description"
        author = "Author name"
        date = "YYYY-MM-DD"
        reference = "Reference URL"
        hash = "File hash"
        severity = "low|medium|high|critical"
        
    strings:
        $string1 = "pattern1" nocase
        $string2 = { hex_pattern }
        $string3 = /regex_pattern/
        
    condition:
        # of them
}
```

## Adding New Rules

1. Create new rule files in appropriate category directory
2. Follow naming convention: `category_description.yar`
3. Test rules before deployment
4. Update rule metadata with proper severity and references

## Rule Management

- Enable/disable rules via API endpoints
- Update rules through the dashboard
- Monitor rule performance and false positives
- Regular rule updates recommended

## Best Practices

- Use specific patterns to reduce false positives
- Include comprehensive metadata
- Test rules against clean and malicious samples
- Document rule logic and references
- Use appropriate severity levels

## Rule Sources

- Public YARA rule repositories
- Internal threat research
- Malware analysis results
- Threat intelligence feeds
- Community contributions

## Maintenance

- Review rules monthly
- Update based on new threats
- Remove outdated rules
- Optimize performance
- Document changes
