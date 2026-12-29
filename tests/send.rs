//! Apps run the client's futures on whatever threads their runtime has, so every group of methods must give `Send`
//! futures. Compiling this file is the test; nothing here runs.
#![allow(dead_code, unreachable_code)]

use rsocialbox::client::bot::{BotBuilder, SocialboxBot};
use rsocialbox::client::{
    BoardChange, Builder, ChallengeHandler, ChatChange, DeviceLink, SocialboxClient, SpaceMethods,
};
use rsocialbox::files::{IdentityFile, SessionFile};
use std::future::Future;
use std::path::PathBuf;

/// What `tokio::spawn` asks of a future.
fn spawnable<F: Future + Send + 'static>(_: F) {}

fn any<T>() -> T {
    unreachable!("only compiled")
}

fn opening(builder: Builder, session: SessionFile, identity: IdentityFile, history: PathBuf) {
    spawnable(builder.connect());
    let again = session.clone();
    spawnable(SocialboxClient::restore(session, None));
    let directory = history.clone();
    spawnable(async move { SocialboxClient::open(again, &directory, None).await });
    spawnable(async move { SocialboxClient::open_kept(identity, &history, None).await });
    spawnable(async move { DeviceLink::new("coffee.com", None).await });
}

fn account(c: SocialboxClient, handler: Box<dyn ChallengeHandler>) {
    spawnable(async move {
        c.complete_challenges(handler.as_ref()).await?;
        c.maintain_sessions().await?;
        c.moving().move_to(&any(), any(), any()).await?;
        c.management().get_status().await?;
        c.invitations().list().await?;
        c.sync().pull().await
    });
}

fn mail(c: SocialboxClient) {
    spawnable(async move {
        c.inbox().send(&any()).await?;
        c.inbox().list_entries().await;
        c.contacts().list().await?;
        c.contacts().resolve(&any()).await?;
        c.notifications().list_entries().await?;
        c.links().resolve(&any()).await?;
        c.files().list_entries().await
    });
}

fn spaces(c: SocialboxClient, chat: ChatChange, board: BoardChange) {
    spawnable(async move {
        let (space, account) = (any(), any());
        c.chats().list_direct_chats().await?;
        c.chats().start_direct(&account, None).await?;
        c.chats().subscribe_live(&any::<Vec<_>>(), true).await?;
        c.chats().append(&space, chat).await?;
        c.chats().ban(&space, &account, 0).await?;
        c.chats().rekey_private(&space, Some(&account)).await?;
        c.boards().get_timeline(10).await?;
        c.boards().subscribe_live(&any::<Vec<_>>()).await?;
        c.boards().append(&space, board).await?;
        c.boards().transfer(&space, &account).await?;
        c.p2p().get_call(&space).await
    });
}

fn bots(builder: BotBuilder, bot: SocialboxBot) {
    spawnable(builder.start());
    spawnable(async move { bot.send(&any()).await });
}
