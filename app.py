from pathlib import Path

import streamlit as st

from analyzer import DEFAULT_TRUSTED, analyze

SAMPLES = Path(__file__).parent / "samples"


def defang(url: str) -> str:
    return url.replace("http", "hxxp").replace(".", "[.]")


st.set_page_config(page_title="Phishing email analyzer")
st.title("Phishing email analyzer")

trusted_text = st.sidebar.text_area(
    "Domains you trust (one per line)", "\n".join(sorted(DEFAULT_TRUSTED)), height=260
)
trusted = {d.strip().lower() for d in trusted_text.splitlines() if d.strip()}

upload = st.file_uploader("Upload an .eml file", type="eml")
sample = st.selectbox("Or try a sample", ["None"] + sorted(p.name for p in SAMPLES.glob("*.eml")))

if upload:
    raw = upload.getvalue()
elif sample != "None":
    raw = (SAMPLES / sample).read_bytes()
else:
    st.info("Upload an email or choose a sample to see its risk score.")
    st.stop()

report = analyze(raw, trusted)
mail = report.email

show = {"High risk": st.error, "Suspicious": st.warning, "Low risk": st.success}
show[report.verdict](f"{report.verdict}: {report.score} out of 100")
st.progress(report.score)

# Email content is untrusted, so it is shown only as plain text, never markdown or HTML.
st.text(f"Subject: {mail.subject}\nFrom: {mail.from_name} <{mail.from_addr}>\n"
        f"Reply-To: {mail.reply_to or '-'}")

st.subheader("Reasons")
if not report.findings:
    st.write("No warning signs found. This does not guarantee the email is safe.")
for finding in report.findings:
    st.text(f"+{finding.points}  {finding.reason}")

st.subheader("Authentication results")
st.table([{"check": m.upper(), "result": mail.auth.get(m, "missing")} for m in ("spf", "dkim", "dmarc")])

with st.expander(f"Links ({len(mail.links)})"):
    for link in mail.links:
        st.text(f"{defang(link.text.strip()) or '(no text)'}  ->  {defang(link.href)}")

with st.expander(f"Attachments ({len(mail.attachments)})"):
    for item in mail.attachments:
        st.text(f"{item.filename!r}  {item.content_type}  {len(item.data)} bytes")
