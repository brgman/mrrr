//! Sending emails. For now the only mailer writes the email in the server log,
//! so the project needs no SMTP server and no mail credentials.
//!
//! Handlers only know the `Mailer` trait: replacing `LogMailer` by a real SMTP
//! mailer later does not change any other file.

use tracing::warn;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailKind {
    VerifyEmail,
    ResetPassword,
}

/// One email to send. No `Debug` on purpose: it contains a secret token that
/// must never end up in a log by accident.
pub struct Mail {
    pub to: String,
    pub kind: MailKind,
    pub token: String,
}

pub trait Mailer: Send + Sync {
    fn send(&self, mail: Mail);
}

/// Development mailer: "sends" the email by writing it in the log.
/// NEVER use it in production: the log would contain valid tokens.
pub struct LogMailer;

impl Mailer for LogMailer {
    fn send(&self, mail: Mail) {
        warn!(
            to = %mail.to,
            kind = ?mail.kind,
            token = %mail.token,
            "DEV MAILER: no email sent, the token is written here instead"
        );
    }
}

/// Test mailer: keeps the emails in memory so tests can read the tokens.
#[cfg(test)]
#[derive(Default)]
pub struct MemoryMailer {
    pub sent: std::sync::Mutex<Vec<Mail>>,
}

#[cfg(test)]
impl Mailer for MemoryMailer {
    fn send(&self, mail: Mail) {
        if let Ok(mut sent) = self.sent.lock() {
            sent.push(mail);
        }
    }
}

#[cfg(test)]
impl MemoryMailer {
    /// Removes and returns the last email sent, if any.
    #[allow(clippy::unwrap_used)]
    pub fn take_last(&self) -> Option<Mail> {
        self.sent.lock().unwrap().pop()
    }

    #[allow(clippy::unwrap_used)]
    pub fn count(&self) -> usize {
        self.sent.lock().unwrap().len()
    }
}
