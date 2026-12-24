pub mod exchange_manager {
    use crate::{
        chip::{
            messaging::{
                reliable_message_mgr::{
                    SharedReliableMessageMgr, ReliableMessageMgr,
                },
                //exchange_context::ExchangeContext,
            },
            transport::session_mgr::{
                //SessionManagerGetter,
                SessionManagerTrait,
            },
        },
        ChipErrorResult,
        //chip_core_error, chip_sdk_error,
        chip_ok,
    };

    use core::ptr::NonNull;

    /*
    pub mod context_pool {
        use super::ExchangeContext;

        use crate::{
            chip::{
                messaging::{
                    exchange_context::shared::Alloactor as Pool,
                },
                chip_lib::{
                    core::reference_counted::rc::{DefaultAlloactor, Rc},
                    support::{
                        pool::ObjectPool,
                        iterators::Loop,
                    },
                },
            },
        };

        use core::cell::RefCell;

        const ALLOACTOR_CAP: usize = 1;
        pub type Alloactor = DefaultAlloactor<RefCell<Pool>, ALLOACTOR_CAP>;
        pub type SharedPool = Rc<RefCell<Pool>, Alloactor>;

        pub fn new() -> Alloactor {
            Alloactor::new()
        }

        pub fn execute_for_all_context<F>(pool: &SharedPool, mut f: F)
        where
            F: FnOnce(*mut ExchangeContext) + FnMut(*mut ExchangeContext),
        {
            if let Ok(pool) = pool.try_borrow_mut() {
                pool.for_each_active_object(|e: *mut RefCell<ExchangeContext>| {
                    //f(e);
                    Loop::Continue
                });
            }
        }
    }

    pub use context_pool::SharedPool as ContextPool;
    */

    pub struct ExchangeManager<'a> {
        m_reliable_message_mgr: ReliableMessageMgr,
        m_session_mgr: Option<NonNull<dyn SessionManagerTrait + 'a>>,
    }

    impl<'a> ExchangeManager<'a> {
        pub const fn new() -> Self {
            Self {
                m_reliable_message_mgr: ReliableMessageMgr::new(),
                m_session_mgr: None,
            }
        }

        /*
         *  Initialize the ExchangeManager object. Within the lifetime
         *  of this instance, this method is invoked once after object
         *  construction until a call to Shutdown is made to terminate the
         *  instance.
         *
         */
        pub fn init(&mut self, session_mgr: Option<NonNull<dyn SessionManagerTrait + 'a>>) -> ChipErrorResult {
            self.m_session_mgr = session_mgr;

            //TODO: not implement all yet

            chip_ok!()
        }

        pub fn get_reliable_message_mgr(&self) -> SharedReliableMessageMgr {
            self.m_reliable_message_mgr.shared()
        }

        pub fn get_session_manager(&self) -> Option<&mut dyn SessionManagerTrait> {
            unsafe {
                self.m_session_mgr.map(|mut ptr| ptr.as_mut())
            }
        }
    }
}

pub type ExchangeManager = exchange_manager::ExchangeManager<'static>;
