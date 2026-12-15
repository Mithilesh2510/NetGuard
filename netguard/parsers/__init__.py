from netguard.parsers.cisco_ios import CiscoIOSParser
from netguard.parsers.fortios import FortiOSParser
from netguard.parsers.junos import JunOSParser

PARSERS = {"cisco_ios": CiscoIOSParser, "fortios": FortiOSParser, "junos": JunOSParser}
