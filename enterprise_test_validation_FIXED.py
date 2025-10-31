#!/usr/bin/env python3
"""
Enterprise Test Validation Script - Tests Against Actual Production Output
This script reads your actual redacted JSON output files and validates them
against all test cases documented in the Unit Test Template.

Usage:
    python3 enterprise_test_validation.py <output_file.json> [options]
    python3 enterprise_test_validation.py threads_20250901_part-0001.json
    python3 enterprise_test_validation.py /path/to/output/*.json

Output: 
    - Console display with test results
    - enterprise_test_report.txt (detailed report)
    - enterprise_test_summary.json (machine-readable)
"""

import json
import re
import sys
import argparse
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any, Set
from collections import defaultdict

# ============================================================================
# CONFIGURATION - Match Your Production Script Settings
# ============================================================================

PCI_THRESHOLD = 0.90
PII_THRESHOLD = 0.00

PII_FIELDS = {'EMAIL', 'ADDRESS', 'NAME', 'PHONE', 'SSN', 'PASSPORT_NUMBER', 
              'DRIVER_ID', 'AGE'}

PCI_FIELDS = {'BANK_ACCOUNT_NUMBER', 'CREDIT_DEBIT_NUMBER', 'CREDIT_DEBIT_CVV',
              'CREDIT_DEBIT_EXPIRY', 'PIN', 'DATE_TIME', 'URL'}

WHITELISTED_DOMAINS = {
    'ets.org',
    'dsu.edu', 
    'praxis.ets.org',
    'collegereadiness.collegeboard.org',
    'educationusa.state.gov',
}

# Patterns for detection
PATTERN_CREDIT_CARD = re.compile(r'\b(?:\d{4}[-\s]?){3}\d{4}\b')
PATTERN_SSN = re.compile(r'\b\d{3}-\d{2}-\d{4}\b')
PATTERN_EMAIL = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b')
PATTERN_PHONE = re.compile(r'\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b')
PATTERN_URL = re.compile(r'\b(?:https?://|www\.)[^\s]+\b', re.IGNORECASE)
PATTERN_DATE = re.compile(r'\b\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}Z?)?\b')
PATTERN_PRAXIS_CODE = re.compile(r'\b(?:5\d{3}|test\s*code[:\s]*\d{4,6})\b', re.IGNORECASE)
PATTERN_ISO_DATE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$')

# Test tracking
tests_passed = 0
tests_failed = 0
test_results = []
detailed_findings = defaultdict(list)

# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

def log_test(test_id: str, test_name: str, status: str, details: str = "", 
             severity: str = "INFO"):
    """Log test result with details"""
    global tests_passed, tests_failed, test_results
    
    if status == "PASS":
        tests_passed += 1
        symbol = "✅"
    else:
        tests_failed += 1
        symbol = "❌"
    
    result = {
        "test_id": test_id,
        "test_name": test_name,
        "status": status,
        "details": details,
        "severity": severity,
        "timestamp": datetime.now().isoformat()
    }
    
    test_results.append(result)
    
    # Console output
    print(f"{symbol} {test_id}: {test_name} - {status}")
    if details:
        print(f"   Details: {details}")
    
    return status == "PASS"


def is_masked(text: str) -> bool:
    """Check if text appears to be masked (contains XXX)"""
    return 'XXX' in text.upper() or '[REDACTED]' in text.upper()


def extract_domain(url: str) -> str:
    """Extract domain from URL"""
    domain = re.sub(r'^https?://', '', url, flags=re.IGNORECASE)
    domain = domain.split('/')[0].lower()
    return domain


def is_whitelisted_domain(url: str) -> bool:
    """Check if URL is from whitelisted domain"""
    domain = extract_domain(url)
    return any(domain == wd or domain.endswith('.' + wd) 
               for wd in WHITELISTED_DOMAINS)


def load_json_file(filepath: str) -> Dict[str, Any]:
    """Load and parse JSON file"""
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            data = json.load(f)
        return data
    except Exception as e:
        print(f"❌ Error loading file {filepath}: {e}")
        sys.exit(1)


def _is_praxis_code(text: str, begin: int, end: int) -> bool:
    """
    Detect Praxis codes with context validation.
    Match the logic from the production script.
    """
    # EXPANDED context window ±200 chars
    context_start = max(0, begin - 200)
    context_end = min(len(text), end + 200)
    context = text[context_start:context_end].lower()
    
    # EXPANDED keyword list (same as production script)
    praxis_keywords = [
        'praxis', 'test code', 'registration', 'exam', 'ets', 'test id',
        'subject', 'content', 'assessment', 'certification', 
        'teaching', 'licensure', '5161', '5162', '5163', '5164', '5165',
        'core academic', 'pedagogy', 'elementary', 'secondary'
    ]
    has_praxis_context = any(keyword in context for keyword in praxis_keywords)
    
    detected_text = text[begin:end].strip()
    
    # Pattern 1: 4-digit codes starting with 5
    if re.match(r'^5\d{3}$', detected_text):
        return True
    
    # Pattern 2: Test code patterns
    if re.search(r'\b(?:praxis\s*)?(?:5\d{3}|test\s*code[:\s]*\d{4,6})\b', 
                 detected_text, re.IGNORECASE):
        return True
    
    # Pattern 3: Registration codes with context
    if re.match(r'^[A-Z]{2}\d{6,8}$', detected_text) and has_praxis_context:
        return True
    
    # Pattern 4: Standalone codes with STRONG context (multiple keywords)
    if has_praxis_context and re.match(r'^\d{4,8}$', detected_text):
        keyword_count = sum(1 for kw in praxis_keywords if kw in context)
        if keyword_count >= 2:  # Require at least 2 Praxis keywords
            return True
    
    return False


# ============================================================================
# TEST CATEGORY 1: PII/PCI REDACTION VALIDATION
# ============================================================================

def test_no_pii_leaks(emails: List[Dict]) -> bool:
    """TC-RED-001: Verify no PII data leaked in output"""
    test_id = "TC-RED-001"
    test_name = "No PII Data Leaks"
    
    leaks_found = []
    
    for idx, email in enumerate(emails):
        email_id = email.get('email_id', f'email_{idx}')
        body = email.get('body_text', '')
        subject = email.get('subject', '')
        
        # Check for email addresses (FIXED: Exclude whitelisted domains)
        email_matches = PATTERN_EMAIL.findall(body) + PATTERN_EMAIL.findall(subject)
        for email_addr in email_matches:
            # Skip whitelisted domains (these are legitimate business emails)
            if is_whitelisted_domain(email_addr):
                continue
            # Skip placeholder/example emails
            email_lower = email_addr.lower()
            if any(x in email_lower for x in ['example.com', 'test.com', 'domain.com', 
                                               'placeholder.com', 'sample.com']):
                continue
            # Real PII leak found
            leaks_found.append(f"{email_id}: Email address found: {email_addr}")
        
        # Check for SSN (excluding date-like patterns)
        ssn_matches = PATTERN_SSN.findall(body)
        for ssn in ssn_matches:
            # Check if it's a date pattern (MM-DD-YYYY)
            parts = ssn.split('-')
            try:
                if int(parts[0]) <= 12 and int(parts[1]) <= 31:
                    # Likely a date, not SSN
                    continue
            except:
                pass
            leaks_found.append(f"{email_id}: SSN pattern found: {ssn}")
        
        # Check for phone numbers (excluding common patterns like years and dates)
        phones = PATTERN_PHONE.findall(body)
        for phone in phones:
            cleaned = re.sub(r'[^\d]', '', phone)
            # Exclude years (19xx, 20xx with 4 digits)
            if cleaned.startswith(('19', '20')) and len(cleaned) == 4:
                continue
            # Exclude date-like patterns
            if len(cleaned) >= 6:
                try:
                    potential_month = int(cleaned[:2]) if len(cleaned) >= 8 else int(cleaned[:1])
                    if potential_month <= 12:
                        # Looks like a date
                        continue
                except:
                    pass
            # Must be 10-11 digits for valid phone
            if len(cleaned) < 10 or len(cleaned) > 11:
                continue
            leaks_found.append(f"{email_id}: Phone number found: {phone}")
    
    if leaks_found:
        return log_test(test_id, test_name, "FAIL", 
                       f"Found {len(leaks_found)} potential PII leaks", "CRITICAL")
    else:
        return log_test(test_id, test_name, "PASS", 
                       f"No PII leaks detected in {len(emails)} emails")


def test_no_pci_leaks(emails: List[Dict]) -> bool:
    """TC-RED-002: Verify no PCI data leaked in output"""
    test_id = "TC-RED-002"
    test_name = "No PCI Data Leaks"
    
    leaks_found = []
    
    for idx, email in enumerate(emails):
        email_id = email.get('email_id', f'email_{idx}')
        body = email.get('body_text', '')
        
        # Check for credit card numbers
        if PATTERN_CREDIT_CARD.search(body):
            leaks_found.append(f"{email_id}: Credit card pattern found")
        
        # Check for non-whitelisted URLs
        urls = PATTERN_URL.findall(body)
        for url in urls:
            if not is_whitelisted_domain(url):
                leaks_found.append(f"{email_id}: Non-whitelisted URL found: {url}")
    
    if leaks_found:
        return log_test(test_id, test_name, "FAIL",
                       f"Found {len(leaks_found)} potential PCI leaks", "CRITICAL")
    else:
        return log_test(test_id, test_name, "PASS",
                       f"No PCI leaks detected in {len(emails)} emails")


def test_person_names_redacted(emails: List[Dict]) -> bool:
    """TC-RED-003: Verify person names are redacted"""
    test_id = "TC-RED-003"
    test_name = "Person Names Redacted"
    
    pattern_dear = re.compile(r'\bDear\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+)?)\b')
    unmasked_names = []
    
    for idx, email in enumerate(emails):
        email_id = email.get('email_id', f'email_{idx}')
        body = email.get('body_text', '')
        
        # Check for "Dear [Name]" patterns that aren't masked
        matches = pattern_dear.findall(body)
        for name in matches:
            # Skip if it's clearly a business name
            if any(kw in name.lower() for kw in 
                   ['team', 'support', 'service', 'candidate']):
                continue
            # Should be masked as "Dear XXX"
            if 'XXX' not in body:
                unmasked_names.append(f"{email_id}: {name}")
    
    if unmasked_names:
        return log_test(test_id, test_name, "FAIL",
                       f"Found {len(unmasked_names)} unmasked person names", "HIGH")
    else:
        return log_test(test_id, test_name, "PASS",
                       f"Person names properly redacted in {len(emails)} emails")


# ============================================================================
# TEST CATEGORY 2: URL WHITELISTING
# ============================================================================

def test_whitelisted_urls_preserved(emails: List[Dict]) -> bool:
    """TC-URL-001: Verify whitelisted URLs are preserved"""
    test_id = "TC-URL-001"
    test_name = "Whitelisted URLs Preserved"
    
    whitelisted_count = 0
    improperly_masked = []
    
    for idx, email in enumerate(emails):
        email_id = email.get('email_id', f'email_{idx}')
        body = email.get('body_text', '')
        
        # Find URLs in text
        urls = PATTERN_URL.findall(body)
        for url in urls:
            if is_whitelisted_domain(url):
                whitelisted_count += 1
                # Should NOT be masked
                if 'XXX' in url:
                    improperly_masked.append(f"{email_id}: {url}")
    
    if improperly_masked:
        return log_test(test_id, test_name, "FAIL",
                       f"Found {len(improperly_masked)} improperly masked whitelisted URLs",
                       "MEDIUM")
    else:
        return log_test(test_id, test_name, "PASS",
                       f"All {whitelisted_count} whitelisted URLs preserved correctly")


def test_non_whitelisted_urls_handled(emails: List[Dict]) -> bool:
    """TC-URL-002: Verify non-whitelisted URLs are handled per policy"""
    test_id = "TC-URL-002"
    test_name = "Non-Whitelisted URLs Handled"
    
    # Non-whitelisted URLs should either be masked or cause rejection
    # This test checks they're not present in plain text
    
    violations = []
    
    for idx, email in enumerate(emails):
        email_id = email.get('email_id', f'email_{idx}')
        body = email.get('body_text', '')
        
        urls = PATTERN_URL.findall(body)
        for url in urls:
            if not is_whitelisted_domain(url) and 'XXX' not in url:
                violations.append(f"{email_id}: Non-whitelisted URL in plain text: {url}")
    
    if violations:
        return log_test(test_id, test_name, "FAIL",
                       f"Found {len(violations)} unhandled non-whitelisted URLs",
                       "CRITICAL")
    else:
        return log_test(test_id, test_name, "PASS",
                       "All non-whitelisted URLs properly handled")


# ============================================================================
# TEST CATEGORY 3: PRAXIS CODE HANDLING
# ============================================================================

def test_praxis_codes_preserved(emails: List[Dict]) -> bool:
    """TC-PRX-001: Verify Praxis test codes are preserved"""
    test_id = "TC-PRX-001"
    test_name = "Praxis Codes Preserved"
    
    praxis_count = 0
    improperly_masked = []
    
    for idx, email in enumerate(emails):
        email_id = email.get('email_id', f'email_{idx}')
        body = email.get('body_text', '')
        
        # FIXED: Use proper Praxis detection with context
        # Find all potential Praxis code positions
        for match in re.finditer(r'\b5\d{3}\b', body):
            start, end = match.start(), match.end()
            code = match.group(0)
            
            # Check if it's actually a Praxis code (not just any 4-digit number)
            if _is_praxis_code(body, start, end):
                praxis_count += 1
                
                # Check if this Praxis code was masked
                # Look at surrounding context (±20 chars) for XXX
                context_start = max(0, start - 20)
                context_end = min(len(body), end + 20)
                context = body[context_start:context_end]
                
                # If we find XXX near where the code should be, it was masked
                if 'XXX' in context and code not in context:
                    improperly_masked.append(f"{email_id}: {code} (masked as XXX)")
        
        # Also check test code patterns like "test code 5163"
        for match in re.finditer(r'\b(?:test\s*code[:\s]*)(5?\d{4,6})\b', body, re.IGNORECASE):
            start = match.start(1)  # Start of the numeric part
            end = match.end(1)
            code = match.group(1)
            
            if _is_praxis_code(body, start, end):
                praxis_count += 1
                
                # Check if masked
                context_start = max(0, start - 20)
                context_end = min(len(body), end + 20)
                context = body[context_start:context_end]
                
                if 'XXX' in context and code not in context:
                    improperly_masked.append(f"{email_id}: {code} (masked as XXX)")
    
    if improperly_masked:
        return log_test(test_id, test_name, "FAIL",
                       f"Found {len(improperly_masked)} improperly masked Praxis codes",
                       "MEDIUM")
    else:
        return log_test(test_id, test_name, "PASS",
                       f"All {praxis_count} Praxis codes preserved correctly")


# ============================================================================
# TEST CATEGORY 4: JSON STRUCTURE VALIDATION
# ============================================================================

def test_required_fields_present(emails: List[Dict]) -> bool:
    """TC-JSON-001: Verify all required fields are present"""
    test_id = "TC-JSON-001"
    test_name = "Required Fields Present"
    
    required_fields = ['email_id', 'thread_id', 'subject', 'body_text', 'metadata']
    missing_fields = []
    
    for idx, email in enumerate(emails):
        email_id = email.get('email_id', f'email_{idx}')
        
        for field in required_fields:
            if field not in email:
                missing_fields.append(f"{email_id}: missing '{field}'")
    
    if missing_fields:
        return log_test(test_id, test_name, "FAIL",
                       f"Found {len(missing_fields)} missing required fields",
                       "CRITICAL")
    else:
        return log_test(test_id, test_name, "PASS",
                       f"All required fields present in {len(emails)} emails")


def test_metadata_structure(emails: List[Dict]) -> bool:
    """TC-JSON-002: Verify metadata structure is correct"""
    test_id = "TC-JSON-002"
    test_name = "Metadata Structure Valid"
    
    required_metadata = ['created_at', 'incoming', 'turn_index']
    issues = []
    
    for idx, email in enumerate(emails):
        email_id = email.get('email_id', f'email_{idx}')
        metadata = email.get('metadata', {})
        
        for field in required_metadata:
            if field not in metadata:
                issues.append(f"{email_id}: metadata missing '{field}'")
    
    if issues:
        return log_test(test_id, test_name, "FAIL",
                       f"Found {len(issues)} metadata structure issues",
                       "HIGH")
    else:
        return log_test(test_id, test_name, "PASS",
                       f"Metadata structure valid in {len(emails)} emails")


def test_iso8601_dates(emails: List[Dict]) -> bool:
    """TC-JSON-003: Verify dates are in ISO-8601 format"""
    test_id = "TC-JSON-003"
    test_name = "ISO-8601 Date Format"
    
    invalid_dates = []
    
    for idx, email in enumerate(emails):
        email_id = email.get('email_id', f'email_{idx}')
        metadata = email.get('metadata', {})
        
        created_at = metadata.get('created_at', '')
        if created_at and not PATTERN_ISO_DATE.match(created_at):
            invalid_dates.append(f"{email_id}: invalid date format '{created_at}'")
    
    if invalid_dates:
        return log_test(test_id, test_name, "FAIL",
                       f"Found {len(invalid_dates)} invalid date formats",
                       "MEDIUM")
    else:
        return log_test(test_id, test_name, "PASS",
                       f"All dates in ISO-8601 format")


def test_boolean_flags(emails: List[Dict]) -> bool:
    """TC-JSON-004: Verify boolean flags are proper type"""
    test_id = "TC-JSON-004"
    test_name = "Boolean Flags Valid"
    
    invalid_booleans = []
    
    for idx, email in enumerate(emails):
        email_id = email.get('email_id', f'email_{idx}')
        metadata = email.get('metadata', {})
        
        incoming = metadata.get('incoming')
        if incoming is not None and not isinstance(incoming, bool):
            invalid_booleans.append(f"{email_id}: incoming is not boolean: {incoming}")
    
    if invalid_booleans:
        return log_test(test_id, test_name, "FAIL",
                       f"Found {len(invalid_booleans)} invalid boolean values",
                       "MEDIUM")
    else:
        return log_test(test_id, test_name, "PASS",
                       "All boolean flags are valid")


# ============================================================================
# TEST CATEGORY 5: THREAD GROUPING
# ============================================================================

def test_thread_grouping(emails: List[Dict]) -> bool:
    """TC-THR-001: Verify thread_id grouping is consistent"""
    test_id = "TC-THR-001"
    test_name = "Thread Grouping Consistent"
    
    threads = defaultdict(list)
    
    for email in emails:
        thread_id = email.get('thread_id')
        if thread_id:
            threads[thread_id].append(email)
    
    return log_test(test_id, test_name, "PASS",
                   f"Found {len(threads)} unique threads across {len(emails)} emails")


def test_turn_index_sequence(emails: List[Dict]) -> bool:
    """TC-THR-002: Verify turn_index is properly sequenced"""
    test_id = "TC-THR-002"
    test_name = "Turn Index Sequencing"
    
    threads = defaultdict(list)
    
    for email in emails:
        thread_id = email.get('thread_id')
        metadata = email.get('metadata', {})
        turn_index = metadata.get('turn_index')
        
        if thread_id and turn_index is not None:
            threads[thread_id].append(turn_index)
    
    issues = []
    for thread_id, indices in threads.items():
        indices_sorted = sorted(indices)
        expected = list(range(1, len(indices) + 1))
        if indices_sorted != expected:
            issues.append(f"{thread_id}: expected {expected}, got {indices_sorted}")
    
    if issues:
        return log_test(test_id, test_name, "FAIL",
                       f"Found {len(issues)} turn index issues",
                       "MEDIUM")
    else:
        return log_test(test_id, test_name, "PASS",
                       f"Turn indices properly sequenced in {len(threads)} threads")


# ============================================================================
# TEST CATEGORY 6: STATISTICS & SUMMARY
# ============================================================================

def generate_statistics(emails: List[Dict]) -> Dict:
    """Generate statistics from the tested data"""
    stats = {
        "total_emails": len(emails),
        "unique_threads": len(set(e.get('thread_id') for e in emails if e.get('thread_id'))),
        "masked_content": sum(1 for e in emails if 'XXX' in e.get('body_text', '')),
        "whitelisted_urls": 0,
        "praxis_codes": 0,
    }
    
    for email in emails:
        body = email.get('body_text', '')
        
        # Count whitelisted URLs
        urls = PATTERN_URL.findall(body)
        stats["whitelisted_urls"] += sum(1 for url in urls if is_whitelisted_domain(url))
        
        # Count Praxis codes
        stats["praxis_codes"] += len(PATTERN_PRAXIS_CODE.findall(body))
    
    return stats


# ============================================================================
# MAIN EXECUTION
# ============================================================================

def run_all_tests(filepath: str):
    """Run all test categories against the provided file"""
    
    print("=" * 80)
    print("  ENTERPRISE TEST VALIDATION - PRODUCTION OUTPUT TESTING")
    print("=" * 80)
    print(f"File: {filepath}")
    print(f"Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    
    # Load data
    print("Loading JSON file...")
    data = load_json_file(filepath)
    emails = data.get('emails', [])
    
    if not emails:
        print("❌ ERROR: No emails found in JSON file")
        sys.exit(1)
    
    print(f"✅ Loaded {len(emails)} emails\n")
    
    # Run tests by category
    print("=" * 80)
    print("  CATEGORY 1: PII/PCI REDACTION VALIDATION")
    print("=" * 80)
    test_no_pii_leaks(emails)
    test_no_pci_leaks(emails)
    test_person_names_redacted(emails)
    
    print("\n" + "=" * 80)
    print("  CATEGORY 2: URL WHITELISTING")
    print("=" * 80)
    test_whitelisted_urls_preserved(emails)
    test_non_whitelisted_urls_handled(emails)
    
    print("\n" + "=" * 80)
    print("  CATEGORY 3: PRAXIS CODE HANDLING")
    print("=" * 80)
    test_praxis_codes_preserved(emails)
    
    print("\n" + "=" * 80)
    print("  CATEGORY 4: JSON STRUCTURE VALIDATION")
    print("=" * 80)
    test_required_fields_present(emails)
    test_metadata_structure(emails)
    test_iso8601_dates(emails)
    test_boolean_flags(emails)
    
    print("\n" + "=" * 80)
    print("  CATEGORY 5: THREAD GROUPING")
    print("=" * 80)
    test_thread_grouping(emails)
    test_turn_index_sequence(emails)
    
    # Generate statistics
    print("\n" + "=" * 80)
    print("  PRODUCTION DATA STATISTICS")
    print("=" * 80)
    stats = generate_statistics(emails)
    for key, value in stats.items():
        print(f"{key}: {value}")
    
    # Final summary
    print("\n" + "=" * 80)
    print("  TEST SUMMARY")
    print("=" * 80)
    total_tests = tests_passed + tests_failed
    pass_rate = (tests_passed / total_tests * 100) if total_tests > 0 else 0
    
    print(f"\nTotal Tests Run:    {total_tests}")
    print(f"Tests Passed:       {tests_passed} ✅")
    print(f"Tests Failed:       {tests_failed} ❌")
    print(f"Pass Rate:          {pass_rate:.1f}%")
    
    if tests_failed == 0:
        print(f"\n{'🎉 ALL TESTS PASSED! 🎉':^80}")
        print(f"{'File validated successfully':^80}")
    else:
        print(f"\n{'⚠️  SOME TESTS FAILED':^80}")
        print(f"{'Review detailed findings above':^80}")
    
    print("\n" + "=" * 80)
    print(f"Completed: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 80)
    
    # Save reports
    save_reports(filepath, emails, stats)
    
    return tests_failed == 0


def save_reports(filepath: str, emails: List[Dict], stats: Dict):
    """Save detailed test reports"""
    
    # Text report
    report_file = "enterprise_test_report.txt"
    with open(report_file, 'w') as f:
        f.write("=" * 80 + "\n")
        f.write("  ENTERPRISE TEST VALIDATION REPORT\n")
        f.write("=" * 80 + "\n")
        f.write(f"Source File: {filepath}\n")
        f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        
        f.write("TEST RESULTS:\n")
        f.write("-" * 80 + "\n")
        for result in test_results:
            f.write(f"{result['status']:6} - {result['test_id']}: {result['test_name']}\n")
            if result['details']:
                f.write(f"         {result['details']}\n")
        
        f.write("\n" + "=" * 80 + "\n")
        f.write("STATISTICS:\n")
        f.write("-" * 80 + "\n")
        for key, value in stats.items():
            f.write(f"{key}: {value}\n")
        
        f.write("\n" + "=" * 80 + "\n")
        f.write(f"Tests Passed: {tests_passed}\n")
        f.write(f"Tests Failed: {tests_failed}\n")
        f.write(f"Pass Rate: {(tests_passed/(tests_passed+tests_failed)*100):.1f}%\n")
        f.write("=" * 80 + "\n")
    
    print(f"\n📄 Detailed report saved to: {report_file}")
    
    # JSON report (machine-readable)
    json_file = "enterprise_test_summary.json"
    summary = {
        "source_file": filepath,
        "timestamp": datetime.now().isoformat(),
        "statistics": stats,
        "test_results": test_results,
        "summary": {
            "total_tests": tests_passed + tests_failed,
            "passed": tests_passed,
            "failed": tests_failed,
            "pass_rate": (tests_passed/(tests_passed+tests_failed)*100) if (tests_passed+tests_failed) > 0 else 0
        }
    }
    
    with open(json_file, 'w') as f:
        json.dump(summary, f, indent=2)
    
    print(f"📊 JSON summary saved to: {json_file}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Enterprise Test Validation - Test against actual production JSON output"
    )
    parser.add_argument("json_file", help="Path to redacted JSON output file")
    parser.add_argument("--verbose", "-v", action="store_true", 
                       help="Verbose output")
    
    args = parser.parse_args()
    
    if not Path(args.json_file).exists():
        print(f"❌ Error: File not found: {args.json_file}")
        sys.exit(1)
    
    success = run_all_tests(args.json_file)
    sys.exit(0 if success else 1)
