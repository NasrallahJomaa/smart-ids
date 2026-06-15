# Smart-IDS WordPress container — extends the official image with:
#   - sudo + iptables (for Layer B C2 firewall)
#   - Magika CLI (for upload guard)
#   - wp-cli (so wp commands survive container recreate)
#   - default-mysql-client (for DB inspection from inside)
FROM wordpress:6.6-apache

# Install OS-level utilities and iptables binary.
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        sudo iptables \
        python3 python3-pip python3-venv \
        default-mysql-client \
        curl ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Allow www-data to invoke iptables (Layer B C2 firewall) and chattr (Layer 2
# Immutability Monitor) without a password. Both binaries can be at /sbin or
# /usr/bin/ depending on distro/path; we list both. Mode 0440 is required by
# sudo or it ignores the file.
RUN echo "www-data ALL=(root) NOPASSWD: /sbin/iptables, /usr/sbin/iptables, /usr/bin/chattr, /bin/chattr" > /etc/sudoers.d/smart-ids && \
    chmod 0440 /etc/sudoers.d/smart-ids

# Install Magika (Google's content-type classifier). Use --break-system-packages
# because Debian 12 marks pip as externally-managed; this is fine for a self-
# contained container image. pip puts the magika binary in /usr/local/bin/
# directly when invoked as root.
RUN pip install --quiet --break-system-packages magika && \
    test -x /usr/local/bin/magika

# Install wp-cli so we can run `wp ...` inside the container.
RUN curl -sO https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar && \
    chmod +x wp-cli.phar && mv wp-cli.phar /usr/local/bin/wp

# Apache: the base wordpress:6.6-apache image ships with `AllowOverride None`
# for /var/www/, which silently discards php_value directives in .htaccess —
# including Smart-IDS's `php_value auto_prepend_file …`. Flip it to All so
# Layer 0 actually wires in. (mod_php SAPI also means .user.ini is ignored,
# so .htaccess is the only path.) Verifies the patch took before continuing.
RUN sed -i '/<Directory \/var\/www\/>/,/<\/Directory>/{s/AllowOverride None/AllowOverride All/}' /etc/apache2/apache2.conf && \
    grep -A 1 "<Directory /var/www/>" /etc/apache2/apache2.conf | grep -q "AllowOverride All"

# The base image already sets CMD; keep it.
