import re
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

DOMAINS_KB = {
    "Web Development": "web website app application frontend backend html css javascript php react flask django node portal online system crud task management",
    "Food & Hospitality": "food order restaurant delivery menu cart billing kitchen catering hospitality online ordering",
    "Healthcare": "hospital patient disease medical doctor treatment health clinical medicine care diagnosis vitals triage",
    "Agriculture": "crop farm soil harvest farmer agriculture plant seed irrigation fertilizer yield pest cold storage",
    "Traffic & Transport": "vehicle traffic road signal transit transport driver commute map navigation route gps congestion",
    "Fintech": "bank money payment fraud transaction financial wallet credit investment tax standard accounting escrow",
    "Education": "student school university learning course teacher study curriculum exam quiz skills training peer library attendance doubt",
}

CONCEPT_EXPANSION = {
    "web": "html css javascript php react flask django frontend backend sql mysql python fullstack",
    "online": "web html css javascript backend database api sql mysql",
    "system": "python java sql mysql database backend software application",
    "manage": "database sql mysql crud backend python php",
    "management": "database sql mysql crud backend python php javascript",
    "order": "web javascript sql mysql backend api php python",
    "library": "database sql mysql search crud java python php",
    "attendance": "database sql mysql python web dashboard analytics",
    "student": "education web database sql python portal",
    "traffic": "python machine learning ai data analytics maps iot",
    "congestion": "python machine learning ai data analytics maps routing",
    "rerouting": "python algorithms graph maps gps navigation",
    "doubt": "web python nlp machine learning matching chat",
    "matcher": "python machine learning nlp tfidf algorithms",
    "tasks": "web html css javascript crud frontend backend",
}

TOKEN_PATTERN = r"(?u)\b[a-z0-9+#.-]+\b"


def _normalize_text(text):
    if not text:
        return ""
    return re.sub(r"\s+", " ", str(text).strip().lower())


def _expand_problem_text(text):
    clean = _normalize_text(text)
    if not clean:
        return ""
    tokens = re.findall(TOKEN_PATTERN, clean)
    extras = [CONCEPT_EXPANSION[tok] for tok in tokens if tok in CONCEPT_EXPANSION]
    return clean + " " + " ".join(extras)


def categorize_problem(description):
    clean_desc = _normalize_text(description)
    if not clean_desc:
        return "General"

    texts = list(DOMAINS_KB.values()) + [clean_desc]
    vectorizer = TfidfVectorizer(stop_words="english", token_pattern=TOKEN_PATTERN)
    try:
        tfidf_matrix = vectorizer.fit_transform(texts)
    except ValueError:
        return "General"

    similarity = cosine_similarity(tfidf_matrix[-1], tfidf_matrix[:-1])[0]
    if similarity.size == 0 or float(similarity.max()) <= 0.0:
        return "General"

    domain_names = list(DOMAINS_KB.keys())
    return domain_names[int(similarity.argmax())]


def get_matched_skills(solver_skills_str, problem_desc):
    skills_clean = _normalize_text(solver_skills_str)
    expanded_desc = _expand_problem_text(problem_desc)
    if not skills_clean or not expanded_desc:
        return []

    skill_tokens = {
        tok.strip()
        for tok in re.split(r"[,;/|\n]+|\s+", skills_clean)
        if len(tok.strip()) > 1
    }
    desc_tokens = set(re.findall(TOKEN_PATTERN, expanded_desc))
    return sorted(skill_tokens & desc_tokens)


def calculate_match_percentage(solver_skills_str, problem_desc):
    skills_clean = _normalize_text(solver_skills_str)
    expanded_desc = _expand_problem_text(problem_desc)
    if not skills_clean or not expanded_desc:
        return 0

    vectorizer = TfidfVectorizer(stop_words="english", token_pattern=TOKEN_PATTERN)
    try:
        tfidf_matrix = vectorizer.fit_transform([skills_clean, expanded_desc])
    except ValueError:
        return 0

    score = float(cosine_similarity(tfidf_matrix[0:1], tfidf_matrix[1:2])[0][0])
    if score <= 0.0:
        return 0
    return min(95, int(round((score ** 0.5) * 100)))


def evaluate_match(solver_skills_str, problem_title, problem_desc):
    combined = f"{problem_title or ''} {problem_desc or ''}".strip()
    domain = categorize_problem(combined)
    full_text = f"{problem_title or ''} {domain} {problem_desc or ''}".strip()
    pct = calculate_match_percentage(solver_skills_str, full_text)
    matched = get_matched_skills(solver_skills_str, full_text)
    return {
        "problem_title": problem_title or "",
        "domain": domain,
        "matched_skills": matched,
        "match_percentage": pct,
    }