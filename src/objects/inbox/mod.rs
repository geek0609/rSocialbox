//! Inbox objects (`inbox` and `notifications` function sets).

mod delivery;
mod message;
mod notification;

pub use delivery::{
    DEFAULT_RETENTION, Delivery, DeliveryResult, DeliveryStatus, InboxBody, InboxCategory,
    InboxChange, InboxItem, InboxReceipt, InboxSettings, InboxStamp, MAX_ALERT_SIZE,
    SEALED_KEY_LENGTH, SharedCategory,
};
pub use message::{
    AliasRole, Importance, InboxMessageType, MAX_REPLY_TO, MailContent, Message, MessageAlias,
    MessageSummary, ReadReceipt,
};
pub use notification::{
    EXCERPT_LENGTH, KnownEntity, MAX_ACTION_ID, MAX_KNOWN_ENTITIES, MAX_PARTICIPANTS,
    NotificationAction, NotificationActionStyle, NotificationActionType, NotificationContent,
    NotificationDetails, NotificationResponse, ReportDetails, notification_category,
    notification_command,
};
