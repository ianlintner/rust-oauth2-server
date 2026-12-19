// Collection, field, direction, unique. This is both the execution plan and checksum input.
const INDEXES: &[(&str, &str, i32, bool)] = &[
    ("clients", "client_id", 1, true),
    ("users", "username", 1, true),
    ("users", "email", 1, false),
    ("tokens", "access_token", 1, true),
    // Cosmos drops sparse; unique would then forbid multiple missing refresh tokens.
    ("tokens", "refresh_token", 1, false),
    // Admin revocation by storage id; allow legacy duplicates.
    ("tokens", "id", 1, false),
    // Cosmos requires indexes on sorted fields.
    ("clients", "created_at", -1, false),
    ("users", "created_at", -1, false),
    ("tokens", "created_at", -1, false),
    ("authorization_codes", "code", 1, true),
    ("device_authorizations", "device_code", 1, true),
    ("device_authorizations", "user_code", 1, true),
    ("device_authorizations", "client_id", 1, false),
    ("resources", "resource_uri", 1, true),
    (
        "transaction_authorizations",
        "transaction_authorization_id",
        1,
        true,
    ),
    ("trusted_issuers", "issuer", 1, true),
    // The uniqueness violation is the DPoP replay check.
    ("dpop_jtis", "jti", 1, true),
];

use super::{IndexModel, IndexOptions, MongoStorage, OAuth2Error};
use futures::TryStreamExt;
use mongodb::bson::{doc, Document};
use std::fmt::Write;

const NAME: &str = "0001_v2_indexes";

fn index_checksum() -> String {
    let mut canonical = String::new();
    for (collection, field, direction, unique) in INDEXES {
        writeln!(canonical, "{collection}:{field}:{direction}:{unique}").unwrap();
    }
    oauth2_core::at_rest::sha256_hex(canonical.as_bytes())
}

fn validate(row: &Document, checksum: &str) -> Result<(), OAuth2Error> {
    if row.get_i32("version").ok() != Some(1)
        || row.get_str("name").ok() != Some(NAME)
        || row.get_str("checksum").ok() != Some(checksum)
    {
        return Err(OAuth2Error::new(
            "server_error",
            Some("Unsupported or changed MongoDB migration"),
        ));
    }
    Ok(())
}

fn index(field: &str, direction: i32, unique: bool) -> IndexModel {
    IndexModel::builder()
        .keys(doc! { (field): direction })
        .options(unique.then(|| IndexOptions::builder().unique(true).build()))
        .build()
}

impl MongoStorage {
    async fn ensure_indexes(&self) -> Result<(), OAuth2Error> {
        for &(collection, field, direction, unique) in INDEXES {
            self.db
                .collection::<Document>(collection)
                .create_index(index(field, direction, unique))
                .await
                .map_err(Self::mongo_err_to_oauth)?;
        }
        Ok(())
    }

    async fn check_ledger(
        ledger: &mongodb::Collection<Document>,
        checksum: &str,
    ) -> Result<bool, OAuth2Error> {
        let mut rows = ledger
            .find(doc! {})
            .await
            .map_err(Self::mongo_err_to_oauth)?;
        let mut applied = false;
        while let Some(row) = rows.try_next().await.map_err(Self::mongo_err_to_oauth)? {
            validate(&row, checksum)?;
            applied = true;
        }
        Ok(applied)
    }

    pub(super) async fn migrate_indexes(&self) -> Result<(), OAuth2Error> {
        let ledger = self.db.collection::<Document>("_schema_migrations");
        ledger
            .create_index(index("version", 1, true))
            .await
            .map_err(Self::mongo_err_to_oauth)?;
        let checksum = index_checksum();
        let applied = Self::check_ledger(&ledger, &checksum).await?;
        self.ensure_indexes().await?;
        if !applied {
            let row = doc! { "version": 1, "name": NAME, "checksum": &checksum,
            "applied_at": chrono::Utc::now().to_rfc3339() };
            if let Err(err) = ledger.insert_one(row).await {
                if !Self::duplicate_key_error(&err) {
                    return Err(Self::mongo_err_to_oauth(err));
                }
            }
        }
        // A concurrent initializer may have recorded both the baseline and a newer version.
        if !Self::check_ledger(&ledger, &checksum).await? {
            return Err(OAuth2Error::new(
                "server_error",
                Some("Missing MongoDB migration baseline"),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_baseline_documents_are_accepted() {
        let checksum = index_checksum();
        assert_eq!(checksum.len(), 64);
        let baseline = doc! { "version": 1, "name": "0001_v2_indexes", "checksum": &checksum };
        assert!(validate(&baseline, &checksum).is_ok());
        for change in [
            doc! { "version": 2 },
            doc! { "version": 0 },
            doc! { "version": "1" },
            doc! { "checksum": "drift" },
            doc! { "name": "unknown" },
        ] {
            let mut invalid = baseline.clone();
            invalid.extend(change);
            assert!(validate(&invalid, &checksum).is_err());
        }
    }
}
