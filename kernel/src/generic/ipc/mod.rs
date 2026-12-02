//! QuarkOS Inter-Process Communication (IPC) subsystem.

pub mod answerbox;
pub mod call;
pub mod phone;
pub mod sys;

pub use answerbox::{Answerbox, get_ipc_box_0, set_ipc_box_0, IPC_BOX_0};
pub use call::IpcCallItem;
pub use phone::{Phone, PhoneState};
