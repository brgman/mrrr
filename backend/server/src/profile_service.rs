//! The `ProfileService` gRPC service: read and update the caller's own profile.
//! Every call is behind the auth interceptor.

use sqlx::PgPool;
use tonic::{Request, Response, Status};
use tracing::{error, info};

use crate::auth::interceptor::caller;
use crate::profiles::{self, ProfileFields};
use crate::proto::v1::profile_service_server::ProfileService;
use crate::proto::v1::{GetMyProfileRequest, Profile, UpdateMyProfileRequest};

pub struct ProfileServiceImpl {
    pool: PgPool,
}

impl ProfileServiceImpl {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn internal(detail: &str) -> Status {
    error!(detail, "internal error");
    Status::internal("internal error")
}

fn to_proto(fields: ProfileFields) -> Profile {
    Profile {
        display_name: fields.display_name,
        bio: fields.bio,
        phone: fields.phone,
        address: fields.address,
        music_genres: fields.music_genres,
    }
}

fn from_proto(profile: Profile) -> ProfileFields {
    ProfileFields {
        display_name: profile.display_name,
        bio: profile.bio,
        phone: profile.phone,
        address: profile.address,
        music_genres: profile.music_genres,
    }
}

#[tonic::async_trait]
impl ProfileService for ProfileServiceImpl {
    async fn get_my_profile(
        &self,
        request: Request<GetMyProfileRequest>,
    ) -> Result<Response<Profile>, Status> {
        // The owner is the caller, never an id taken from the message.
        let user_id = caller(&request)?;
        let fields = profiles::get(&self.pool, user_id)
            .await
            .map_err(|e| internal(&e.to_string()))?
            .unwrap_or_default();
        Ok(Response::new(to_proto(fields)))
    }

    async fn update_my_profile(
        &self,
        request: Request<UpdateMyProfileRequest>,
    ) -> Result<Response<Profile>, Status> {
        let user_id = caller(&request)?;
        let profile = request
            .into_inner()
            .profile
            .ok_or_else(|| Status::invalid_argument("profile is required"))?;

        let fields = profiles::validate(from_proto(profile))
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        profiles::save(&self.pool, user_id, &fields)
            .await
            .map_err(|e| internal(&e.to_string()))?;

        info!(user_id = %user_id, "profile updated");
        Ok(Response::new(to_proto(fields)))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::auth::interceptor::AuthUser;
    use tonic::Code;
    use uuid::Uuid;

    async fn new_user(pool: &PgPool, email: &str) -> Uuid {
        sqlx::query_scalar("INSERT INTO users (email) VALUES ($1) RETURNING id")
            .bind(email)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    fn as_user<T>(user: Uuid, message: T) -> Request<T> {
        let mut request = Request::new(message);
        request.extensions_mut().insert(AuthUser(user));
        request
    }

    fn profile(name: &str, address: &str) -> Profile {
        Profile {
            display_name: name.to_owned(),
            bio: "I like music".to_owned(),
            phone: "0102030405".to_owned(),
            address: address.to_owned(),
            music_genres: vec!["rock".to_owned()],
        }
    }

    async fn update(svc: &ProfileServiceImpl, user: Uuid, p: Profile) -> Result<Profile, Status> {
        svc.update_my_profile(as_user(user, UpdateMyProfileRequest { profile: Some(p) }))
            .await
            .map(Response::into_inner)
    }

    async fn get(svc: &ProfileServiceImpl, user: Uuid) -> Profile {
        svc.get_my_profile(as_user(user, GetMyProfileRequest {}))
            .await
            .unwrap()
            .into_inner()
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_new_account_has_an_empty_profile(pool: PgPool) {
        let user = new_user(&pool, "sven@example.com").await;
        let svc = ProfileServiceImpl::new(pool);
        assert_eq!(get(&svc, user).await, Profile::default());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn update_then_get_returns_what_was_saved(pool: PgPool) {
        let user = new_user(&pool, "tina@example.com").await;
        let svc = ProfileServiceImpl::new(pool);
        let saved = update(&svc, user, profile("  Tina  ", "1 rue X"))
            .await
            .unwrap();
        assert_eq!(saved.display_name, "Tina"); // trimmed
        assert_eq!(get(&svc, user).await, saved);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn each_user_has_their_own_profile(pool: PgPool) {
        let a = new_user(&pool, "uma@example.com").await;
        let b = new_user(&pool, "vic@example.com").await;
        let svc = ProfileServiceImpl::new(pool);
        update(&svc, a, profile("Uma", "address of Uma"))
            .await
            .unwrap();
        // B did not save anything: B sees an empty profile, not A's.
        assert_eq!(get(&svc, b).await, Profile::default());
        update(&svc, b, profile("Vic", "address of Vic"))
            .await
            .unwrap();
        assert_eq!(get(&svc, a).await.address, "address of Uma");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn invalid_profiles_are_refused_and_not_saved(pool: PgPool) {
        let user = new_user(&pool, "walt@example.com").await;
        let svc = ProfileServiceImpl::new(pool);
        let err = update(&svc, user, profile(&"a".repeat(51), "x"))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);
        let err = svc
            .update_my_profile(as_user(user, UpdateMyProfileRequest { profile: None }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);
        assert_eq!(get(&svc, user).await, Profile::default());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn calls_without_the_interceptor_are_refused(pool: PgPool) {
        let svc = ProfileServiceImpl::new(pool);
        let err = svc
            .get_my_profile(Request::new(GetMyProfileRequest {}))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::Unauthenticated);
    }
}
