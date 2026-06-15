import math
import re
from collections import Counter

# ── Tree-sitter setup (graceful fallback if unavailable) ──
TS_AVAILABLE = False
TS_PARSER = None

try:
    from tree_sitter import Language, Parser
    from tree_sitter_php import language_php
    _PHP_LANG = Language(language_php())
    TS_PARSER = Parser(_PHP_LANG)
    TS_AVAILABLE = True
except Exception:
    pass

# ── Constants ──
SUSPICIOUS_KEYWORDS = {
    'eval': 10,
    'shell_exec': 10,
    'system': 10,
    'exec': 8,
    'passthru': 8,
    'base64_decode': 5,
    'gzuncompress': 5,
    'str_rot13': 5,
    'file_get_contents': 3,
    'fopen': 2,
    'include': 2,
    'require': 2,
}

DANGEROUS_CHAINS = [
    r'eval\s*\(\s*base64_decode',
    r'eval\s*\(\s*gzuncompress',
    r'base64_decode\s*\(\s*str_rot13',
    r'eval\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)',
    r'system\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)',
    r'exec\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)',
    r'shell_exec\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)',
    r'passthru\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)',
    r'preg_replace\s*\(\s*["\']\s*/.*/e\s*["\']',
    r'call_user_func\s*\(\s*base64_decode',
    r'call_user_func_array\s*\(\s*base64_decode',
    r'create_function\s*\(.*eval',
    r'assert\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)',
    r'file_put_contents\s*\(\s*.*\$_(GET|POST|REQUEST|COOKIE)',
    r'include\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)',
]


# ── WordPress-domain signal patterns ──
# These are trust signals — when present they indicate code is a real WP
# plugin/theme, not a webshell impersonating one. Used by 10 new domain features.
WP_HOOK_PATTERNS = re.compile(r'\b(?:add_action|add_filter|do_action|apply_filters|register_activation_hook|register_deactivation_hook)\s*\(', re.IGNORECASE)
WP_FUNCTION_PATTERN = re.compile(r'\b(?:wp_|get_option|update_option|get_post_meta|update_post_meta|esc_html|esc_attr|esc_url|sanitize_text_field|wp_die|current_user_can|is_admin|wp_nonce_field|wp_verify_nonce|wp_create_nonce|admin_url|plugin_dir_path|plugin_dir_url|plugins_url|wp_enqueue_script|wp_enqueue_style|register_setting|register_rest_route)\s*\(', re.IGNORECASE)
WP_CONSTANT_PATTERN = re.compile(r'\b(?:ABSPATH|WPINC|WP_CONTENT_DIR|WP_CONTENT_URL|WP_PLUGIN_DIR|WP_PLUGIN_URL|WP_DEBUG|DB_NAME|DB_USER|DB_PASSWORD|WP_HOME|WP_SITEURL|MULTISITE)\b')
WP_PLUGIN_HEADER = re.compile(r'/\*[\s\S]{0,500}?Plugin\s+Name\s*:', re.IGNORECASE)
WP_THEME_HEADER = re.compile(r'/\*[\s\S]{0,500}?Theme\s+Name\s*:', re.IGNORECASE)
WP_TEXTDOMAIN_PATTERN = re.compile(r"\b(?:__|_e|esc_html__|esc_attr__|esc_html_e|esc_attr_e|_x|_n|_nx|load_plugin_textdomain|load_theme_textdomain)\s*\(", re.IGNORECASE)
WP_NONCE_PATTERN = re.compile(r'\b(?:wp_create_nonce|wp_verify_nonce|wp_nonce_field|check_admin_referer|check_ajax_referer)\s*\(', re.IGNORECASE)
WP_DB_PATTERN = re.compile(r'\$wpdb\s*->|\$wpdb\s*\[|global\s+\$wpdb', re.IGNORECASE)


# ── Raw count features that get log(1+x) compression ──
# These all scale linearly with file size and were responsible for the
# Q4 (largest-file) FP bias the size-shortcut audit caught in v3.
# Densities, ratios, entropies (clamped), and binary flags are NOT here —
# they're already size-invariant or bounded.
LOG_COMPRESSED_FEATURES = frozenset({
    # Group 4-5: suppressor + risk score
    'suppressor_count', 'weighted_risk_score',
    # Group 6: 12 keyword counts
    'eval_count', 'shell_exec_count', 'system_count', 'exec_count', 'passthru_count',
    'base64_decode_count', 'gzuncompress_count', 'str_rot13_count',
    'file_get_contents_count', 'fopen_count', 'include_count', 'require_count',
    # Group 7: goto/labels
    'goto_count', 'label_count',
    # Group 8: hex
    'hex_string_count', 'hex_unique_patterns',
    # Group 10: new detectors (raw counts only — local_file_read_eval is binary)
    'chr_arithmetic_depth', 'php_wrapper_count',
    'dangerous_var_assignment_count', 'local_file_read_count',
    # Group 11: AST raw counts (densities stay as-is)
    'variable_function_call_count', 'array_function_call_count',
    'function_definition_count', 'class_definition_count',
    # Group 12: WP-domain raw counts (flags + hook_density stay as-is)
    'wp_action_count', 'wp_filter_count', 'wp_function_count',
    'wp_constant_count', 'wp_textdomain_count', 'wp_nonce_count',
    'wpdb_call_count',
})


def calculate_entropy(content: str) -> float:
    if not content:
        return 0.0
    length = len(content)
    char_counts = Counter(content)
    return -sum((count / length) * math.log2(count / length) for count in char_counts.values() if count > 0)


def get_window_entropies(content: str, window_size: int = 500, step: int = 150) -> list:
    if len(content) <= window_size:
        return [calculate_entropy(content)]
    entropies = []
    for i in range(0, len(content) - window_size + 1, step):
        window = content[i:i + window_size]
        entropies.append(calculate_entropy(window))
    return entropies


def count_keyword(content: str, keyword: str) -> int:
    """Count occurrences of a keyword as a function call."""
    pat = re.compile(r'\b' + re.escape(keyword) + r'\s*\(', re.IGNORECASE)
    return len(pat.findall(content))


def _walk_ast(node, callback):
    callback(node)
    for child in node.children:
        _walk_ast(child, callback)


def extract_ast_features(content: str, total_lines: int) -> dict:
    """Extract 14 AST-based features using Tree-sitter PHP parser."""
    defaults = {
        "eval_node_density": 0.0,
        "shell_exec_node_density": 0.0,
        "dynamic_call_density": 0.0,
        "include_node_density": 0.0,
        "require_node_density": 0.0,
        "call_user_func_density": 0.0,
        "variable_function_call_count": 0,
        "array_function_call_count": 0,
        "function_definition_count": 0,
        "class_definition_count": 0,
        "conditional_density": 0.0,
        "loop_density": 0.0,
        "string_concat_density": 0.0,
        "base64_node_density": 0.0,
    }

    if not TS_AVAILABLE or TS_PARSER is None:
        return defaults

    try:
        tree = TS_PARSER.parse(content.encode('utf-8', errors='replace'))
        root = tree.root_node
    except Exception:
        return defaults

    counts = {
        'eval': 0,
        'shell_exec': 0,
        'dynamic_call': 0,
        'include': 0,
        'require': 0,
        'call_user_func': 0,
        'variable_function_call': 0,
        'array_function_call': 0,
        'function_definition': 0,
        'class_definition': 0,
        'conditional': 0,
        'loop': 0,
        'string_concat': 0,
        'base64_decode': 0,
        'total_nodes': 0,
    }

    def visitor(node):
        counts['total_nodes'] += 1
        t = node.type

        if t == 'function_call_expression':
            name_node = None
            var_node = None
            deref_node = None
            for c in node.children:
                if c.type == 'name':
                    name_node = c
                elif c.type == 'variable_name':
                    var_node = c
                elif c.type == 'dereferencable_expression':
                    deref_node = c

            if name_node is not None:
                name_text = name_node.text.decode('utf-8', errors='replace').lower()
                if name_text == 'eval':
                    counts['eval'] += 1
                elif name_text == 'shell_exec':
                    counts['shell_exec'] += 1
                elif name_text == 'call_user_func':
                    counts['call_user_func'] += 1
                elif name_text == 'base64_decode':
                    counts['base64_decode'] += 1
            elif var_node is not None:
                counts['variable_function_call'] += 1
                counts['dynamic_call'] += 1
            elif deref_node is not None:
                # e.g. $arr[0]()
                counts['array_function_call'] += 1
                counts['dynamic_call'] += 1
            else:
                # fallback: any function_call without a simple name is dynamic
                counts['dynamic_call'] += 1

        elif t == 'member_call_expression':
            counts['dynamic_call'] += 1

        elif t == 'include_expression':
            counts['include'] += 1

        elif t == 'require_expression':
            counts['require'] += 1

        elif t == 'function_definition':
            counts['function_definition'] += 1

        elif t == 'class_declaration':
            counts['class_definition'] += 1

        elif t in ('if_statement', 'switch_statement', 'match_expression'):
            counts['conditional'] += 1

        elif t in ('for_statement', 'foreach_statement', 'while_statement', 'do_statement'):
            counts['loop'] += 1

        elif t == 'binary_expression':
            # Check if operator is concatenation (.)
            for c in node.children:
                if c.type == '.' or (c.type == 'concatenation' or c.text == b'.'):
                    counts['string_concat'] += 1
                    break

    _walk_ast(root, visitor)

    lines = max(total_lines, 1)
    return {
        "eval_node_density": round(counts['eval'] / lines, 6),
        "shell_exec_node_density": round(counts['shell_exec'] / lines, 6),
        "dynamic_call_density": round(counts['dynamic_call'] / lines, 6),
        "include_node_density": round(counts['include'] / lines, 6),
        "require_node_density": round(counts['require'] / lines, 6),
        "call_user_func_density": round(counts['call_user_func'] / lines, 6),
        "variable_function_call_count": counts['variable_function_call'],
        "array_function_call_count": counts['array_function_call'],
        "function_definition_count": counts['function_definition'],
        "class_definition_count": counts['class_definition'],
        "conditional_density": round(counts['conditional'] / lines, 6),
        "loop_density": round(counts['loop'] / lines, 6),
        "string_concat_density": round(counts['string_concat'] / lines, 6),
        "base64_node_density": round(counts['base64_decode'] / lines, 6),
    }


def extract_features(content: str) -> dict:
    """Extract the full 48-feature vector."""
    if not content:
        content = ''

    length = len(content)
    lines = max(content.count('\n') + 1, 1)
    content_lower = content.lower()

    # ── Group 1: Entropy (3) ──
    # Tightened clamp (v1.1.2): ceiling 6.5 → 5.8, std-window 2.5 → 1.5.
    # Rationale: a previous wp-config.php false positive (dense AUTH_KEYS/SALTS
    # at ~5.7 entropy) showed entropy was carrying too much weight in the RF.
    # By compressing the feature's range tighter, encoded payloads (raw 5.8-7.0)
    # all clamp to the same saturated value, so the RF can only learn "high vs
    # not-high" instead of "moderately-high vs extreme". Importance in the
    # trained model should drop several-fold.
    ENTROPY_CEILING = 5.8
    global_entropy = min(calculate_entropy(content), ENTROPY_CEILING)
    window_entropies = get_window_entropies(content)
    max_window_entropy = min(max(window_entropies), ENTROPY_CEILING) if window_entropies else 0.0
    std_window_entropy = (sum((e - (sum(window_entropies) / len(window_entropies))) ** 2 for e in window_entropies) / len(window_entropies)) ** 0.5 if window_entropies else 0.0
    std_window_entropy = min(std_window_entropy, 1.5)  # tighter clamp than before (was 2.5)

    # ── Group 2: Variables (3) ──
    variables = re.findall(r'\$[a-zA-Z_\x7f-\xff][a-zA-Z0-9_\x7f-\xff]*', content)
    total_vars = len(variables)
    avg_var_length = sum(len(v) for v in variables) / max(total_vars, 1)
    short_vars = sum(1 for v in variables if len(v) <= 3)  # $a, $ab, $abc
    short_var_ratio = short_vars / max(total_vars, 1)
    var_density = total_vars / max(length / 1000, 1)

    # ── Group 3: Chains (1) ──
    dangerous_chains_count = 0
    for chain in DANGEROUS_CHAINS:
        if re.search(chain, content, re.IGNORECASE):
            dangerous_chains_count += 1

    # ── Group 4: Suppressor (2) ──
    suppressor_count = content.count('@')
    suppressor_density = suppressor_count / max(length, 1)

    # ── Group 5: Risk score (1) ──
    weighted_risk_score = 0.0
    for keyword, weight in SUSPICIOUS_KEYWORDS.items():
        weighted_risk_score += count_keyword(content, keyword) * weight

    # ── Group 6: Keywords (12) ──
    keyword_counts = {
        f"{kw}_count": count_keyword(content, kw)
        for kw in SUSPICIOUS_KEYWORDS.keys()
    }

    # ── Group 7: Goto/labels (3) ──
    goto_count = len(re.findall(r'\bgoto\s+\w+\s*;', content, re.IGNORECASE))
    label_count = len(re.findall(r'^\s*\w+\s*:', content, re.MULTILINE | re.IGNORECASE))
    goto_density = (goto_count + label_count) / max(length, 1)

    # ── Group 8: Hex (3) ──
    hex_strings = re.findall(r'(?:\\x[0-9a-fA-F]{2})+', content)
    hex_string_count = len(hex_strings)
    hex_unique_patterns = len(set(hex_strings))
    hex_density = sum(len(h) for h in hex_strings) / max(length, 1)

    # ── Group 9: Obfuscation (1) ──
    # Deep obfuscation flag — tightened (v1.1.2). Entropy gate raised 5.5 → 5.7
    # alongside the lower clamp ceiling (5.8), so "high entropy" now requires
    # the file to be near the saturated cap, not merely above the PHP-source
    # average. Combined with the mandatory dangerous-chain precondition + hex +
    # suppressor companions, this nearly eliminates false positives on dense
    # benign files (auth keys, base64 lookup tables, minified bundles).
    has_deep_obfuscation = int(
        dangerous_chains_count > 0
        and (
            (max_window_entropy > 5.7 and hex_string_count > 5 and suppressor_count > 2)
            or (short_var_ratio > 0.7 and suppressor_count > 3)
            or (hex_string_count > 10)
        )
    )

    # ── Group 10: New detectors (5) ──
    # chr() arithmetic depth: nested chr() calls
    chr_matches = re.findall(r'chr\s*\(', content, re.IGNORECASE)
    chr_arithmetic_depth = len(chr_matches)

    # local file read + eval pattern: file_get_contents / include / require + eval
    local_file_read_eval = 1 if re.search(r'(file_get_contents|include|require|file)\s*\(.*\).*eval', content, re.IGNORECASE | re.DOTALL) else 0

    # PHP wrapper count: php://filter, php://input, data://, etc.
    php_wrapper_count = len(re.findall(r'php://(filter|input|output|memory|temp|stdin|stdout|stderr|fd|socket)', content, re.IGNORECASE))

    # Dangerous variable assignment: $f='system'; $a='exec'; etc.
    dangerous_var_assignment_count = len(re.findall(
        r'\$\w+\s*=\s*["\']\s*(eval|system|exec|shell_exec|passthru|base64_decode|assert)',
        content, re.IGNORECASE
    ))

    # Local file read count: file_get_contents, readfile, fopen, include, require with local paths
    local_file_read_count = (
        count_keyword(content, 'file_get_contents')
        + count_keyword(content, 'readfile')
        + count_keyword(content, 'fopen')
        + count_keyword(content, 'include')
        + count_keyword(content, 'require')
    )

    # ── Group 11: AST features (14) ──
    ast_features = extract_ast_features(content, lines)

    # ── Group 12: WordPress-domain trust signals (10) ──
    # Computed against the original (not lowercased) content so case-sensitive
    # constants and function names match correctly.
    has_plugin_header   = 1 if WP_PLUGIN_HEADER.search(content) else 0
    has_theme_header    = 1 if WP_THEME_HEADER.search(content) else 0
    wp_action_count     = len(re.findall(r'\b(?:add_action|do_action)\s*\(', content, re.IGNORECASE))
    wp_filter_count     = len(re.findall(r'\b(?:add_filter|apply_filters)\s*\(', content, re.IGNORECASE))
    wp_hook_total       = len(WP_HOOK_PATTERNS.findall(content))
    wp_hook_density     = wp_hook_total / max(lines, 1)
    wp_function_count   = len(WP_FUNCTION_PATTERN.findall(content))
    wp_constant_count   = len(WP_CONSTANT_PATTERN.findall(content))
    wp_textdomain_count = len(WP_TEXTDOMAIN_PATTERN.findall(content))
    wp_nonce_count      = len(WP_NONCE_PATTERN.findall(content))
    wpdb_call_count     = len(WP_DB_PATTERN.findall(content))

    wp_domain = {
        "has_plugin_header":   has_plugin_header,
        "has_theme_header":    has_theme_header,
        "wp_action_count":     wp_action_count,
        "wp_filter_count":     wp_filter_count,
        "wp_hook_density":     round(wp_hook_density, 6),
        "wp_function_count":   wp_function_count,
        "wp_constant_count":   wp_constant_count,
        "wp_textdomain_count": wp_textdomain_count,
        "wp_nonce_count":      wp_nonce_count,
        "wpdb_call_count":     wpdb_call_count,
    }

    # ── Assemble full 58-feature vector ──
    features = {
        "global_entropy": round(global_entropy, 6),
        "max_window_entropy": round(max_window_entropy, 6),
        "std_window_entropy": round(std_window_entropy, 6),
        "avg_var_length": round(avg_var_length, 2),
        "short_var_ratio": round(short_var_ratio, 4),
        "var_density": round(var_density, 4),
        "dangerous_chains_count": dangerous_chains_count,
        "suppressor_count": suppressor_count,
        "suppressor_density": round(suppressor_density, 6),
        "weighted_risk_score": round(weighted_risk_score, 2),
        **keyword_counts,
        "goto_count": goto_count,
        "label_count": label_count,
        "goto_density": round(goto_density, 6),
        "hex_string_count": hex_string_count,
        "hex_unique_patterns": hex_unique_patterns,
        "hex_density": round(hex_density, 6),
        "has_deep_obfuscation": has_deep_obfuscation,
        "chr_arithmetic_depth": chr_arithmetic_depth,
        "local_file_read_eval": local_file_read_eval,
        "php_wrapper_count": php_wrapper_count,
        "dangerous_var_assignment_count": dangerous_var_assignment_count,
        "local_file_read_count": local_file_read_count,
        **ast_features,
        **wp_domain,
    }

    # ── Apply log(1+x) compression to raw count features ──
    # Dampens long-file bias: a 2000-line plugin with eval_count=20 isn't 20×
    # more "malicious-looking" than a 5-line shell with eval_count=1.
    # log1p(20) ≈ 3.04 vs log1p(1) ≈ 0.69 — only ~4× difference.
    # FEATURE_ORDER and feature count (58) remain unchanged.
    for key in LOG_COMPRESSED_FEATURES:
        if key in features:
            features[key] = round(math.log1p(max(0.0, float(features[key]))), 6)

    return features
