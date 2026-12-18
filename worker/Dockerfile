FROM golang:1.24-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    DOTNET_ROOT=/usr/share/dotnet \
    JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64 \
    MAVEN_OPTS="-Xmx2g -XX:+UseG1GC" \
    RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:/usr/share/dotnet:/usr/local/go/bin:${PATH}

# 1. Install base utilities, build toolchains, CLIs, and multi-language runtimes
# Supported languages: C/C++, C# / .NET, Go, Java, JavaScript/TypeScript, Kotlin, Python, Ruby, Rust, PHP
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    unzip \
    git \
    build-essential \
    cmake \
    clang \
    python3 \
    python3-pip \
    python3-venv \
    python3-dev \
    openjdk-17-jdk-headless \
    maven \
    gradle \
    kotlin \
    ruby \
    ruby-dev \
    bundler \
    php-cli \
    php-mbstring \
    php-xml \
    php-curl \
    php-zip \
    composer \
    libicu72 \
    ripgrep \
    fd-find \
    jq \
    sqlite3 \
    zstd \
    procps \
    ca-certificates \
    gnupg \
 && echo "deb [signed-by=/usr/share/keyrings/cloud.google.gpg] https://packages.cloud.google.com/apt cloud-sdk main" | tee -a /etc/apt/sources.list.d/google-cloud-sdk.list \
 && curl -fsSL https://packages.cloud.google.com/apt/doc/apt-key.gpg | gpg --dearmor -o /usr/share/keyrings/cloud.google.gpg \
 && mkdir -p -m 755 /etc/apt/keyrings \
 && curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg | tee /etc/apt/keyrings/githubcli-archive-keyring.gpg > /dev/null \
 && chmod go+r /etc/apt/keyrings/githubcli-archive-keyring.gpg \
 && echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" | tee /etc/apt/sources.list.d/github-cli.list > /dev/null \
 && curl -fsSL https://deb.nodesource.com/setup_24.x | bash - \
 && apt-get update && apt-get install -y --no-install-recommends google-cloud-cli gh nodejs \
 && ( [ -x /usr/bin/fdfind ] && ln -sf /usr/bin/fdfind /usr/local/bin/fd || true ) \
 && npm install -g typescript tsx yarn pnpm \
 && curl -sSL https://dot.net/v1/dotnet-install.sh | bash /dev/stdin --channel 8.0 --install-dir /usr/share/dotnet \
 && ln -s /usr/share/dotnet/dotnet /usr/bin/dotnet \
 && curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --no-modify-path --profile minimal --default-toolchain stable \
 && chmod -R a+rX /usr/local/rustup /usr/local/cargo \
 && rustc --version && cargo --version \
 && rm -rf /var/lib/apt/lists/* /root/.npm /tmp/*

# 2. Download and pre-bake the CodeMender (cm) CLI binary from Google Artifact Registry
RUN curl -L -o /tmp/cm-linux-amd64.zip \
    "https://artifactregistry.googleapis.com/download/v1/projects/cmoc-prod/locations/us/repositories/codemender-cli-production/files/cm%3Astable%3Acm-linux-amd64.zip:download?alt=media" \
 && unzip -q /tmp/cm-linux-amd64.zip -d /tmp/cm-dist \
 && mv /tmp/cm-dist/cm /usr/local/bin/cm \
 && chmod 777 /usr/local/bin/cm \
 && rm -rf /tmp/cm-linux-amd64.zip /tmp/cm-dist

# 3. Pre-bake monorepo-optimized CodeMender defaults & command policy
RUN mkdir -p /etc/codemender \
 && printf '%s\n' \
    'scan:' \
    '  extensions:' \
    '    include:' \
    '      - .c' \
    '      - .cc' \
    '      - .cpp' \
    '      - .cxx' \
    '      - .h' \
    '      - .hpp' \
    '      - .go' \
    '      - .py' \
    '      - .java' \
    '      - .kt' \
    '      - .groovy' \
    '      - .jsp' \
    '      - .rs' \
    '      - .js' \
    '      - .jsx' \
    '      - .mjs' \
    '      - .cjs' \
    '      - .ts' \
    '      - .tsx' \
    '      - .rb' \
    '      - .php' \
    '      - .cs' \
    '      - .sh' \
    '      - .tf' \
    '    exclude:' \
    '      - .min.js' \
    '      - .bundle.js' \
    '      - .d.ts' \
    '      - .snap' \
    '      - .map' \
    '      - .lock' \
    '      - .test.ts' \
    '      - .test.tsx' \
    '      - .test.js' \
    '      - .test.jsx' \
    '      - .spec.ts' \
    '      - .spec.tsx' \
    '      - .spec.js' \
    '      - .cy.ts' \
    '      - .cy.js' \
    '      - .mock.ts' \
    '      - .mock.js' \
    '  exclude_dirs:' \
    '    - node_modules' \
    '    - vendor' \
    '    - third_party' \
    '    - dist' \
    '    - build' \
    '    - target' \
    '    - out' \
    '    - coverage' \
    '    - __pycache__' \
    '    - .git' \
    '    - .codemender' \
    '    - .exploit' \
    '    - .gradle' \
    '    - test' \
    '    - tests' \
    '    - __tests__' \
    '    - __mocks__' \
    '    - testsuite' \
    '    - testsuites' \
    '    - test_suites' \
    '    - test_utils' \
    '    - integration-test' \
    '    - integration-tests' \
    '    - generated-sources' \
    '    - generated-test-sources' \
    '    - scout' \
    '    - qa' \
    '    - fixtures' \
    '    - test_fixtures' \
    '    - cypress' \
    '    - playwright' \
    '    - docs' \
    '    - examples' \
    '    - benchmarks' \
    '  max_file_size_kb: 500' \
    '  incremental: true' \
    'output:' \
    '  plain: true' \
    'tools:' \
    '  confirm_commands: false' \
    '  confirm_writes: false' \
    'execution:' \
    '  interactive_mode: false' \
    '  stall_detection: true' \
    > /etc/codemender/base-config.yaml \
 && printf '%s\n' \
    'block_patterns:' \
    '  - '\''\bgit\s+log\b.*(-S|-G|--grep)'\''' \
    '  - '\''\bgit\s+(push|commit|rebase|reset\s+--hard|clean)\b'\''' \
    > /etc/codemender/command_policy.yaml \
 && mkdir -p /root/.codemender \
 && cp /etc/codemender/base-config.yaml /root/.codemender/config.yaml \
 && cp /etc/codemender/command_policy.yaml /root/.codemender/command_policy.yaml

# 4. Copy and set executable entrypoint script and helper scripts
COPY entrypoint.sh /entrypoint.sh
COPY attach_artifacts.py /attach_artifacts.py
COPY create_issues.py /create_issues.py
COPY resolve_finding.py /resolve_finding.py
COPY create_pr.py /create_pr.py
COPY post_pr_comments.py /post_pr_comments.py
COPY log_hunt.py /log_hunt.py
COPY sync_models.py /sync_models.py
COPY verify_fix.py /verify_fix.py
COPY plan_batch_fix.py /plan_batch_fix.py
COPY batch_fix.py /batch_fix.py
COPY monorepo_profile.py /monorepo_profile.py
COPY plan_scan_shards.py /plan_scan_shards.py
COPY consolidate_scan.py /consolidate_scan.py
RUN chmod +x /entrypoint.sh /attach_artifacts.py /create_issues.py /resolve_finding.py /create_pr.py /post_pr_comments.py /log_hunt.py /sync_models.py /verify_fix.py /plan_batch_fix.py /batch_fix.py /monorepo_profile.py /plan_scan_shards.py /consolidate_scan.py

# 5. Set working directory for scans
WORKDIR /workspace

ENTRYPOINT ["/entrypoint.sh"]
