import os
import re
from queue import LifoQueue


def translate(pat, match_end=r"\Z"):
    """Translate a shell-style pattern to a regular expression.

    The pattern may include ``**<sep>`` (<sep> stands for the platform-specific path separator; "/" on POSIX systems)
    for matching zero or more directory levels and "*" for matching zero or more arbitrary characters except any path
    separator. Wrap meta-characters in brackets for a literal match (i.e., "[?]" to match the literal character "?").

    Using ``match_end=REGEX`` you can provide a regular expression that is appended after the pattern-derived
    expression. The default is to match the end of the string.

    This function is derived from the "fnmatch" module distributed with the Python standard library.

    :copyright: 2001-2016 Python Software Foundation. All rights reserved.
    :license: PSFLv2
    """
    pat, group_chars = _translate_alternatives(pat)

    sep = os.path.sep
    n = len(pat)
    i = 0
    res = ""

    while i < n:
        c = pat[i]
        i += 1

        if c == "*":
            if i + 1 < n and pat[i] == "*" and pat[i + 1] == sep:
                # **/ == wildcard for 0+ full (relative) directory names with trailing slashes; the forward slash stands
                # for the platform-specific path separator
                res += rf"(?:[^\{sep}]*\{sep})*"
                i += 2
            else:
                # * == wildcard for name parts (does not cross path separator)
                res += r"[^\%s]*" % sep
        elif c == "?":
            # ? == any single character excluding path separator
            res += r"[^\%s]" % sep
        elif c == "[":
            j = i
            if j < n and pat[j] == "!":
                j += 1
            if j < n and pat[j] == "]":
                j += 1
            while j < n and pat[j] != "]":
                j += 1
            if j >= n:
                res += "\\["
            else:
                stuff = pat[i:j].replace("\\", "\\\\")
                i = j + 1
                if stuff[0] == "!":
                    stuff = "^" + stuff[1:]
                elif stuff[0] == "^":
                    stuff = "\\" + stuff
                res += "[%s]" % stuff
        elif c in "(|)" and i - 1 in group_chars:
            # regex group syntax generated from {alt1,alt2} by _translate_alternatives
            res += c
        else:
            res += re.escape(c)

    return "(?ms)" + res + match_end


def _character_class_indices(pat):
    """Return the set of indices in `pat` that belong to a ``[...]`` character class.

    Braces and commas inside a character class are literal class members
    (e.g. ``[{]`` matches a literal "{"), so they must not be treated as
    alternative-group syntax. The class parsing mirrors the one in
    `translate`: a leading "!" negates the class, a "]" right after the
    opening bracket (or after "!") is a literal member, and an unterminated
    "[" is a literal character rather than a class.
    """
    indices = set()
    n = len(pat)
    i = 0
    while i < n:
        if pat[i] == "[":
            j = i + 1
            if j < n and pat[j] == "!":
                j += 1
            if j < n and pat[j] == "]":
                j += 1
            while j < n and pat[j] != "]":
                j += 1
            if j < n:
                indices.update(range(i, j + 1))
                i = j + 1
                continue
        i += 1
    return indices


def _parse_braces(pat, class_indices=frozenset()):
    """Return the index pairs of matched braces in `pat` as a list of tuples.

    The dictionary's keys are the indices corresponding to opening braces. Initially,
    they are set to a value of `None`. Once a corresponding closing brace is found,
    the value is updated. All dictionary keys with a positive integer value are valid pairs.

    We cannot rely on re.match("[^\\(\\\\)*]?{.*[^\\(\\\\)*]}") because, while it
    handles unpaired braces and nested pairs of braces, it misses sequences
    of paired braces. For example: "{foo,bar}{bar,baz}" would translate, incorrectly, to
    "(foo|bar\\}\\{bar|baz)" instead of, correctly, to "(foo|bar)(bar|baz)".

    Therefore, this function parses left-to-right, tracking pairs with a LIFO
    queue: pushing opening braces on and popping them off when finding a closing
    brace.
    """
    curly_q = LifoQueue()
    pairs: dict[int, int] = dict()

    for idx, c in enumerate(pat):
        if idx in class_indices:
            continue
        if c == "{":
            if idx == 0 or pat[idx - 1] != "\\":
                # Opening brace is not escaped.
                # Add to dict
                pairs[idx] = None
                # Add to queue
                curly_q.put(idx)
        if c == "}" and curly_q.qsize():
            # If queue is empty, then cannot close pair.
            if idx > 0 and pat[idx - 1] != "\\":
                # Closing brace is not escaped.
                # Pop off the index of the corresponding opening brace, which
                # provides the key in the dict of pairs, and set its value.
                pairs[curly_q.get()] = idx
    return [(opening, closing) for opening, closing in pairs.items() if closing is not None]


def _translate_alternatives(pat):
    """Translates the shell-style alternative portions of the pattern to regular expression groups.

    For example: {alt1,alt2} -> (alt1|alt2)

    Returns the translated pattern and the set of indices of the "(", "|" and ")" characters
    that were generated here, so they can be told apart from literal ones in the pattern.
    """
    # Parse pattern for paired braces, ignoring braces inside character classes.
    class_indices = _character_class_indices(pat)
    brace_pairs = _parse_braces(pat, class_indices)

    pat_list = list(pat)  # Convert to list in order to subscript characters.
    group_chars = set()

    # Convert non-escaped commas within groups to pipes.
    # Passing, e.g. "{a\,b}.txt" to the shell expands to "{a,b}.txt", whereas
    # "{a\,,b}.txt" expands to "a,.txt" and "b.txt"
    for opening, closing in brace_pairs:
        commas = 0

        for i in range(opening + 1, closing):  # Convert non-escaped commas to pipes.
            if i in class_indices:
                continue
            if pat_list[i] == ",":
                if i == opening or pat_list[i - 1] != "\\":
                    pat_list[i] = "|"
                    group_chars.add(i)
                    commas += 1
            elif i in group_chars:
                # Nested groups have their commas converted to pipes when traversing the parent group.
                # So in order to confirm the presence of a comma in the original, shell-style pattern,
                # we must also check for a pipe generated from a comma.
                commas += 1

        # Convert paired braces into parentheses, but only if at least one comma is present.
        if commas > 0:
            pat_list[opening] = "("
            pat_list[closing] = ")"
            group_chars.update((opening, closing))

    return "".join(pat_list), group_chars
