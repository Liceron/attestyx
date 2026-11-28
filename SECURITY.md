# Security

Attestyx stores raw coding-agent conversations, which can contain secrets and customer data. Run the server on a
private network, keep Postgres bound to localhost (as `docker-compose.yml` does), and set strong values in `.env`.

Please report vulnerabilities privately through GitHub's "Report a vulnerability" (Security tab) rather than a public
issue. We aim to reply within 7 days.
