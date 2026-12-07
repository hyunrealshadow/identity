//! Shared serde DTOs for Argon2 options, password hashes, and recovery codes
//! across authentication sub-modules.

use serde::{Deserialize, Serialize};

use crate::user::{
    Argon2Options, Argon2Password, Argon2Variant, Argon2Version, Password,
    RecoveryCodeCredentialData,
};

#[derive(Serialize, Deserialize)]
enum Argon2VariantDto {
    #[serde(rename = "id")]
    Argon2id,
    #[serde(rename = "i")]
    Argon2i,
}

#[derive(Serialize, Deserialize)]
enum Argon2VersionDto {
    #[serde(rename = "1.3")]
    Argon2013,
    #[serde(rename = "1.0")]
    Argon2010,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Argon2OptionsDto {
    variant: Argon2VariantDto,
    version: Argon2VersionDto,
    time_cost: u32,
    memory_cost: u32,
    parallelism: u32,
}

impl From<&Argon2Options> for Argon2OptionsDto {
    fn from(options: &Argon2Options) -> Self {
        Self {
            variant: match options.variant {
                Argon2Variant::Argon2id => Argon2VariantDto::Argon2id,
                Argon2Variant::Argon2i => Argon2VariantDto::Argon2i,
            },
            version: match options.version {
                Argon2Version::Argon2013 => Argon2VersionDto::Argon2013,
                Argon2Version::Argon2010 => Argon2VersionDto::Argon2010,
            },
            time_cost: options.time_cost,
            memory_cost: options.memory_cost,
            parallelism: options.parallelism,
        }
    }
}

impl From<Argon2OptionsDto> for Argon2Options {
    fn from(dto: Argon2OptionsDto) -> Self {
        Self {
            variant: match dto.variant {
                Argon2VariantDto::Argon2id => Argon2Variant::Argon2id,
                Argon2VariantDto::Argon2i => Argon2Variant::Argon2i,
            },
            version: match dto.version {
                Argon2VersionDto::Argon2013 => Argon2Version::Argon2013,
                Argon2VersionDto::Argon2010 => Argon2Version::Argon2010,
            },
            time_cost: dto.time_cost,
            memory_cost: dto.memory_cost,
            parallelism: dto.parallelism,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "algorithm")]
pub(super) enum PasswordDto {
    #[serde(rename = "argon2")]
    Argon2 {
        hash: String,
        salt: String,
        options: Argon2OptionsDto,
    },
}

impl From<&Password> for PasswordDto {
    fn from(password: &Password) -> Self {
        let Password::Argon2(password) = password;
        Self::Argon2 {
            hash: password.hash.clone(),
            salt: password.salt.clone(),
            options: Argon2OptionsDto::from(&password.options),
        }
    }
}

impl From<PasswordDto> for Password {
    fn from(dto: PasswordDto) -> Self {
        let PasswordDto::Argon2 {
            hash,
            salt,
            options,
        } = dto;
        Self::Argon2(Argon2Password {
            hash,
            salt,
            options: Argon2Options::from(options),
        })
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct RecoveryCodeDto {
    secret: PasswordDto,
}

impl From<&RecoveryCodeCredentialData> for RecoveryCodeDto {
    fn from(value: &RecoveryCodeCredentialData) -> Self {
        Self {
            secret: PasswordDto::from(&value.secret),
        }
    }
}

impl From<RecoveryCodeDto> for RecoveryCodeCredentialData {
    fn from(dto: RecoveryCodeDto) -> Self {
        Self {
            secret: Password::from(dto.secret),
        }
    }
}
