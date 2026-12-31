"""Extract one C function's source span from a file."""
import re

def _skip_string(t, i):
    n = len(t)
    q = t[i]
    i += 1
    while i < n:
        c = t[i]
        if c == '\\':
            i += 2
            continue
        if c == q:
            return i + 1
        i += 1
    return n

def _match_paren(t, i):
    """i points at '('; return index after matching ')'."""
    n = len(t); depth = 0
    while i < n:
        c = t[i]
        if c in '"\'':
            i = _skip_string(t, i); continue
        if c == '/' and i + 1 < n and t[i+1] == '*':
            j = t.find('*/', i + 2); i = n if j < 0 else j + 2; continue
        if c == '/' and i + 1 < n and t[i+1] == '/':
            j = t.find('\n', i); i = n if j < 0 else j; continue
        if c == '(':
            depth += 1
        elif c == ')':
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1

def _match_brace(t, i):
    """i points at '{'; return index after matching '}'."""
    n = len(t); depth = 0
    while i < n:
        c = t[i]
        if c in '"\'':
            i = _skip_string(t, i); continue
        if c == '/' and i + 1 < n and t[i+1] == '*':
            j = t.find('*/', i + 2); i = n if j < 0 else j + 2; continue
        if c == '/' and i + 1 < n and t[i+1] == '/':
            j = t.find('\n', i); i = n if j < 0 else j; continue
        if c == '{':
            depth += 1
        elif c == '}':
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1

_TAIL = re.compile(r'(?:__attribute__\s*\(\(|__declspec\s*\(|__asm__|__asm|asm\s*\(|__extension__|__restrict|__inline|inline|__inline__)\s*', re.I)

def _after_params(t, i):
    """From just after ')', return index of body '{' if this is a definition, else None."""
    n = len(t)
    while i < n:
        while i < n and t[i] in ' \t\r\n':
            i += 1
        if i >= n:
            return None
        if t[i] == '{':
            return i
        if t[i] == ';':
            return None
        if t[i] == '(':
            # macro-named declarator, e.g. RENAME(foo)(args) or __attribute__((x))
            i = _match_paren(t, i)
            if i < 0:
                return None
            continue
        m = _TAIL.match(t, i)
        if m:
            i = m.end()
            # __attribute__((...)) -> skip its parens
            while i < n and t[i] == '(':
                i = _match_paren(t, i)
                if i < 0:
                    return None
                while i < n and t[i] in ' \t\r\n':
                    i += 1
            continue
        # unknown token before body (e.g. K&R params, stray macro) -> skip a token
        m2 = re.match(r'[A-Za-z_]\w*', t[i:])
        if m2:
            i += m2.end()
            continue
        return None
    return None

def _start_of_decl(t, name_start):
    """Walk back to the first line of the declaration (return type etc.)."""
    # find start of the line containing name_start
    ls = t.rfind('\n', 0, name_start) + 1
    start = ls
    while True:
        prev_end = start - 1  # the newline before 'start'
        if prev_end <= 0:
            break
        ple = t.rfind('\n', 0, prev_end) + 1
        prev = t[ple:prev_end]
        s = prev.strip()
        if not s:
            break
        if s.endswith(';') or s.endswith('}') or s.endswith('{'):
            break
        if s.startswith('#'):
            break
        if s.endswith(','):  # previous declarator line, keep going
            start = ple
            continue
        # comment-only line just above: stop (don't swallow comments)
        if s.startswith('/*') or s.startswith('*') or s.startswith('//'):
            break
        start = ple
    return start

def extract_function(text, fname, occurrence=None, start_mode='decl'):
    """Return (code, info) for function `fname`. info has 'reason' when it fails."""
    cands = []
    for m in re.finditer(r'(?<![\w.>])' + re.escape(fname) + r'\s*\(', text):
        # reject member access (obj.name, ptr->name) and macro-generated names
        p = m.start() - 1
        if p >= 0 and text[p] in '.>':
            continue
        popen = text.index('(', m.start())
        after = _match_paren(text, popen)
        if after < 0:
            continue
        body = _after_params(text, after)
        if body is None:
            continue
        end = _match_brace(text, body)
        if end < 0:
            continue
        start = _start_of_decl(text, m.start()) if start_mode == 'decl' else text.rfind('\n', 0, m.start()) + 1
        cands.append((start, end))
    if not cands:
        return None, {'reason': 'not_found'}
    # prefer the candidate whose name line starts with a plausible declaration
    if occurrence is not None and occurrence < len(cands):
        s, e = cands[occurrence]
    else:
        # dedupe and take the first (file order)
        cands = sorted(set(cands))
        s, e = cands[0]
    code = '\n'.join(line.rstrip() for line in text[s:e].split('\n'))
    if not code.endswith('\n'):
        code += '\n'
    return code, {'reason': 'ok', 'candidates': len(cands), 'start': s, 'end': e}


def extract_candidates(text, fname, start_mode='decl'):
    """All definition spans for `fname`, deduped, in file order. Returns list of code strings."""
    out = []
    for m in re.finditer(r'(?<![\w.>])' + re.escape(fname) + r'\s*\(', text):
        p = m.start() - 1
        if p >= 0 and text[p] in '.>':
            continue
        popen = text.index('(', m.start())
        after = _match_paren(text, popen)
        if after < 0:
            continue
        body = _after_params(text, after)
        if body is None:
            continue
        end = _match_brace(text, body)
        if end < 0:
            continue
        start = _start_of_decl(text, m.start()) if start_mode == 'decl' else text.rfind('\n', 0, m.start()) + 1
        code = '\n'.join(line.rstrip() for line in text[start:end].split('\n'))
        if not code.endswith('\n'):
            code += '\n'
        if (start, end) not in [(a, b) for a, b, _ in out]:
            out.append((start, end, code))
    return [c for _, _, c in out]

def line_of(text, pos):
    return text.count('\n', 0, pos) + 1
