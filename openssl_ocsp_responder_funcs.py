"""مولّد تلقائياً — مكتبة openssl_ocsp_responder لـ APL.

مكتبة openssl_ocsp_responder للغة APL.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية openssl_ocsp_responder، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

OPENSSL_OCSP_RESPONDER_FUNCS = {
    "وبينسل_وكسب_ريسبوندير_وكسب_ريسبوندير_OCSP_ريسبوندير": "openssl_ocsp_responder.ocsp_responder.OCSPResponder",
    "وبينسل_وكسب_ريسبوندير_وكسب_ريسبوندير_OCSP_ريسبوندير_إيقاف_ريسبوندير": "openssl_ocsp_responder.ocsp_responder.OCSPResponder.stop_responder",
    "وبينسل_وكسب_ريسبوندير_وكسب_ريسبوندير_OCSP_ريسبوندير_احذف_سيرتيفيكات": "openssl_ocsp_responder.ocsp_responder.OCSPResponder.delete_certificate",
    "وبينسل_وكسب_ريسبوندير_وكسب_ريسبوندير_OCSP_ريسبوندير_احذف_كرل_ملف": "openssl_ocsp_responder.ocsp_responder.OCSPResponder.delete_crl_file",
    "وبينسل_وكسب_ريسبوندير_وكسب_ريسبوندير_OCSP_ريسبوندير_استثناء": "openssl_ocsp_responder.ocsp_responder.OCSPResponderException",
    "وبينسل_وكسب_ريسبوندير_وكسب_ريسبوندير_OCSP_ريسبوندير_اكتب_كرل": "openssl_ocsp_responder.ocsp_responder.OCSPResponder.write_crl",
    "وبينسل_وكسب_ريسبوندير_وكسب_ريسبوندير_OCSP_ريسبوندير_بدء_ريسبوندير": "openssl_ocsp_responder.ocsp_responder.OCSPResponder.start_responder",
    "وبينسل_وكسب_ريسبوندير_وكسب_ريسبوندير_OCSP_ريسبوندير_جلب_ستاتوس": "openssl_ocsp_responder.ocsp_responder.OCSPResponder.get_status",
    "وبينسل_وكسب_ريسبوندير_وكسب_ريسبوندير_OCSP_ريسبوندير_جلب_سيرت_وكسب_ريسبونس": "openssl_ocsp_responder.ocsp_responder.OCSPResponder.get_cert_ocsp_response",
    "وبينسل_وكسب_ريسبوندير_وكسب_ريسبوندير_OCSP_ريسبوندير_ريستارت": "openssl_ocsp_responder.ocsp_responder.OCSPResponder.restart",
    "وبينسل_وكسب_ريسبوندير_وكسب_ريسبوندير_OCSP_ريسبوندير_ضبط_ريفوكيد_سيرتيفيكات": "openssl_ocsp_responder.ocsp_responder.OCSPResponder.set_revoked_certificate",
    "وبينسل_وكسب_ريسبوندير_وكسب_ريسبوندير_OCSP_ريسبوندير_ضبط_فيريفيد_سيرتيفيكات": "openssl_ocsp_responder.ocsp_responder.OCSPResponder.set_verified_certificate",
    "وبينسل_وكسب_ريسبوندير_وكسب_ريسبوندير_OCSP_ريسبوندير_هل_اليف": "openssl_ocsp_responder.ocsp_responder.OCSPResponder.is_alive",
}

OPENSSL_OCSP_RESPONDER_CONSTS = {
    "وبينسل_وكسب_ريسبوندير_وكسب_ريسبوندير_CRL_FILE_NAME": "openssl_ocsp_responder.ocsp_responder.CRL_FILE_NAME",
    "وبينسل_وكسب_ريسبوندير_وكسب_ريسبوندير_اتريبوت_FILE_سوفيكس": "openssl_ocsp_responder.ocsp_responder.ATTRIBUTE_FILE_SUFFIX",
}

IMPORT_MODULES = ['openssl_ocsp_responder', 'openssl_ocsp_responder.ocsp_responder']
IMPORT_CHECK = r"(?<![\w.])(?:openssl_ocsp_responder)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

OPENSSL_OCSP_RESPONDER_HELP = [
    "# openssl_ocsp_responder - مكتبة openssl_ocsp_responder للغة APL",
]

_OPENSSL_OCSP_RESPONDER_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _openssl_ocsp_responder_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in OPENSSL_OCSP_RESPONDER_CONSTS:
        return OPENSSL_OCSP_RESPONDER_CONSTS[word]
    if word in OPENSSL_OCSP_RESPONDER_FUNCS:
        return OPENSSL_OCSP_RESPONDER_FUNCS[word] + (open_paren or "")
    return match.group(0)


def OPENSSL_OCSP_RESPONDER_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _OPENSSL_OCSP_RESPONDER_TOKEN.sub(_openssl_ocsp_responder_replace, text)
