package proto

// The certificate of the server itself: panel, phpMyAdmin, webmail, FTP and mail.
const (
	ActServerCertInfo    = "server.cert.info"
	ActServerCertInstall = "server.cert.install"
)

type ServerCertInfo struct {
	MailHost string `json:"mail_host"` // the mail server's own name; empty without a mail server
}

type ServerCertArgs struct {
	CertPEM string `json:"cert_pem"`
	KeyPEM  string `json:"key_pem"`
}
