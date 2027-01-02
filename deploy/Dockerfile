ARG PYTHON_SLIM_IMAGE
FROM --platform=linux/amd64 ${PYTHON_SLIM_IMAGE}
RUN apt-get update && apt-get install -y --no-install-recommends \
        git librsvg2-bin lmodern pandoc tini texlive-fonts-recommended texlive-xetex texlive-lang-italian && rm -rf /var/lib/apt/lists/*
RUN useradd -m lab
WORKDIR /progetto
# Directory scrivibili da lab anche se data/ e results/ sono esclusi dal contesto (.dockerignore)
RUN mkdir -p data results && chown lab:lab data results
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=lab:lab . .
USER lab
ENTRYPOINT ["tini", "--"]
CMD ["bash", "scripts/04_rigenera.sh"]
