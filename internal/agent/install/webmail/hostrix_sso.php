<?php
/**
 * Hostrix one-click sign-in for Roundcube (managed file: changes are overwritten).
 *
 * The panel asks the root agent for a single-use token; the browser POSTs it here once. The token
 * names a file holding the mailbox address and a temporary password for it.
 */
class hostrix_sso extends rcube_plugin
{
    public $task = 'login';

    private const DIR = '/var/lib/hostrix-webmail/sso/';

    public function init()
    {
        $this->add_hook('startup', [$this, 'startup']);
        $this->add_hook('authenticate', [$this, 'authenticate']);
    }

    public function startup($args)
    {
        if ($this->token() !== null) {
            $args['task'] = 'login';
            $args['action'] = 'login';
        }

        return $args;
    }

    public function authenticate($args)
    {
        $token = $this->token();
        if ($token === null) {
            return $args;
        }

        $data = $this->consume($token);
        if ($data === null) {
            $args['user'] = '';
            $args['pass'] = '';
            $args['valid'] = false;
            $args['error'] = 'This sign-in link is invalid or has expired. Open webmail again from the panel.';

            return $args;
        }

        // whoever was signed in in this browser is signed out first
        rcmail::get_instance()->kill_session();

        $args['user'] = $data['user'];
        $args['pass'] = $data['pass'];
        $args['valid'] = true;
        $args['cookiecheck'] = false;

        return $args;
    }

    private function token(): ?string
    {
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST' || !isset($_POST['_hostrix_token'])) {
            return null;
        }

        return is_string($_POST['_hostrix_token']) ? $_POST['_hostrix_token'] : '';
    }

    private function consume(string $token): ?array
    {
        // the panel is the same site on another port; another site must not sign anyone in
        if (($_SERVER['HTTP_SEC_FETCH_SITE'] ?? '') === 'cross-site' || !preg_match('/^[A-Za-z0-9_-]{43}$/D', $token)) {
            return null;
        }

        $used = self::DIR . '.used-' . bin2hex(random_bytes(8));
        // rename() is atomic: of two requests with the same token only one can succeed
        if (!@rename(self::DIR . $token, $used)) {
            return null;
        }
        $data = json_decode((string) @file_get_contents($used), true);
        @unlink($used);

        if (!is_array($data) || (int) ($data['exp'] ?? 0) < time()
            || !is_string($data['user'] ?? null) || !is_string($data['pass'] ?? null)) {
            return null;
        }

        return $data;
    }
}
