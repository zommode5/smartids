FROM python:3.12-slim
RUN useradd -m -u 1000 user
USER user
ENV HOME=/home/user PATH=/home/user/.local/bin:$PATH SMARTIDS_DEMO=1 PYTHONUNBUFFERED=1
WORKDIR $HOME/app
COPY --chown=user requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=user . .
RUN mkdir -p logs .streamlit && printf '[theme]\nbase = "dark"\nprimaryColor = "#3b82f6"\nbackgroundColor = "#050b1a"\nsecondaryBackgroundColor = "#0b1226"\ntextColor = "#e2e8f0"\nfont = "sans serif"\n' > .streamlit/config.toml
EXPOSE 8501
CMD ["streamlit", "run", "src/dashboard.py", "--server.port=8501", "--server.address=0.0.0.0", "--server.headless=true", "--browser.gatherUsageStats=false"]
