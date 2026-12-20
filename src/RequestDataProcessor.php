<?php

namespace Freshbitsweb\LaravelLogEnhancer;

class RequestDataProcessor
{
    /**
     * Sensitive key substrings that MUST always be redacted before writing to logs (KVKK / PCI-DSS).
     */
    private const SENSITIVE_KEYS = [
        'password', 'pass', 'repass', 'passwd', 'secret', 'token', 'api_key', 'apikey',
        'authorization', 'cookie', 'set-cookie', 'x-csrf-token', 'x-xsrf-token', 'x-api-key',
        'card', 'cvv', 'cvc', 'pan', 'iban', 'tc_kimlik', 'tckn', 'identity',
        'phone', 'telefon', 'tel', 'gsm', 'mobile', 'email', 'eposta', 'address', 'adres',
    ];

    /**
     * Adds additional request data to the log message with recursive PII/secret redaction.
     */
    public function __invoke($record)
    {
        if (config('laravel_log_enhancer.log_input_data')) {
            $inputs = request()->except(config('laravel_log_enhancer.ignore_input_fields', []));
            $record['extra']['inputs'] = self::redactSensitiveData($inputs);
        }

        if (config('laravel_log_enhancer.log_request_headers')) {
            $record['extra']['headers'] = self::redactSensitiveData(request()->header());
        }

        if (config('laravel_log_enhancer.log_session_data')) {
            $record['extra']['session'] = self::redactSensitiveData(session()->all());
        }

        if (config('laravel_log_enhancer.log_git_data')) {
            $record['extra']['git'] = $this->getGitDetails();
        }

        if (config('laravel_log_enhancer.log_app_details')) {
            $record['extra']['Application Details'] = [
                'Laravel Version' => app()::VERSION,
                'PHP Version' => phpversion(),
                'Config Cached' => app()->configurationIsCached() ? 'Yes' : 'No',
                'Route Cached' => app()->routesAreCached() ? 'Yes' : 'No',
            ];
        }

        return $record;
    }

    /**
     * Recursively masks secrets, credentials, payment PANs, and KVKK PII fields.
     */
    public static function redactSensitiveData(mixed $data, int $depth = 0): mixed
    {
        if ($depth > 8) {
            return '[TRUNCATED]';
        }
        if (is_array($data)) {
            $out = [];
            foreach ($data as $k => $v) {
                $keyLower = strtolower((string) $k);
                $isSensitive = false;
                foreach (self::SENSITIVE_KEYS as $needle) {
                    if (str_contains($keyLower, $needle)) {
                        $isSensitive = true;
                        break;
                    }
                }
                $out[$k] = $isSensitive ? '[REDACTED]' : self::redactSensitiveData($v, $depth + 1);
            }
            return $out;
        }
        if (is_string($data)) {
            // Redact Bearer tokens or 13-19 digit PAN-like sequences embedded in free text
            $data = preg_replace('/Bearer\s+[A-Za-z0-9\-._~+\/]+=*/i', 'Bearer [REDACTED]', $data) ?? $data;
            $data = preg_replace('/\b(?:\d[ -]*?){13,19}\b/', '[REDACTED-PAN]', $data) ?? $data;
        }
        return $data;
    }

    public function getGitDetails()
    {
        $gitDetails = [];
        $lastCommitDetails = `git show -s --format=%B`;
        $gitDetails['Last Commit Message'] = preg_filter("/(.*?)\n*/s", '\\1', $lastCommitDetails);

        $currentHeadDetails = `git branch -v --no-abbrev`;
        if (
            $currentHeadDetails &&
            preg_match('{^\* (.+?)\s+([a-f0-9]{40})(?:\s|$)}m', $currentHeadDetails, $matches)
        ) {
            $gitDetails['branch'] = $matches[1];
            $gitDetails['commit'] = $matches[2];
        }

        $stagedChanges = `git diff --cached`;
        if ($stagedChanges) {
            $gitDetails['warning'][] = 'Last commit is dirty. Staged changes have been made since this commit.';
        }

        $unStagedChanges = `git diff`;
        if ($unStagedChanges) {
            $gitDetails['warning'][] = 'Last commit is dirty. (Un)staged changes have been made since this commit.';
        }

        return $gitDetails;
    }
}
