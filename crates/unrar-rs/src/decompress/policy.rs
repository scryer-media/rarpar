//! Scoped execution policy: how an archive decodes and hashes its members.
//! Never changes process environment.
use std::cell::Cell;
use std::marker::PhantomData;
use std::num::NonZeroUsize;
use std::rc::Rc;

/// How an archive decodes compressed members.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum DecodeMode {
    /// Use the decoder's normal parallel selection and environment overrides.
    #[default]
    Auto,
    /// Adapt staged RAR5 batches to measured input and inline decode costs.
    /// Keeps the live dictionary; RAR4 and chunked extraction retain Auto behavior.
    Adaptive,
    /// Decode on the calling thread, including solid dictionary continuation.
    /// Hashing retains its independent execution policy, which
    /// [`RarArchive::set_inline_hashing`](crate::RarArchive::set_inline_hashing)
    /// selects.
    Serial,
}

/// Every execution setting of one archive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ExecutionPolicy {
    pub(crate) mode: DecodeMode,
    /// Most threads that decode one member, the calling one included.
    pub(crate) max_decode_threads: Option<NonZeroUsize>,
    /// Start no thread for hashing or for reading a stored member ahead.
    pub(crate) inline_hashing: bool,
}

impl ExecutionPolicy {
    pub(crate) const DEFAULT: Self = Self {
        mode: DecodeMode::Auto,
        max_decode_threads: None,
        inline_hashing: false,
    };

    pub(crate) fn enter(self) -> Scope {
        // Reentrant callbacks may consume an independent archive with its own policy.
        let previous = POLICY.replace(self);
        Scope {
            previous,
            _thread: PhantomData,
        }
    }
}

thread_local! {
    static POLICY: Cell<ExecutionPolicy> = const { Cell::new(ExecutionPolicy::DEFAULT) };
}

/// Whether members decode on the calling thread: asked for by mode, or by a
/// cap of one thread.
pub(crate) fn serial() -> bool {
    let policy = POLICY.get();
    policy.mode == DecodeMode::Serial || policy.max_decode_threads == Some(NonZeroUsize::MIN)
}

pub(crate) fn adaptive() -> bool {
    POLICY.get().mode == DecodeMode::Adaptive
}

/// Most threads that may decode one member, the calling one included;
/// `usize::MAX` without a cap.
pub(crate) fn max_decode_threads() -> usize {
    POLICY
        .get()
        .max_decode_threads
        .map_or(usize::MAX, NonZeroUsize::get)
}

pub(crate) fn inline_hashing() -> bool {
    POLICY.get().inline_hashing
}

pub(crate) struct Scope {
    previous: ExecutionPolicy,
    // The policy must be restored on the same thread, even during unwinding.
    _thread: PhantomData<Rc<()>>,
}

impl DecodeMode {
    /// Change the mode alone, keeping the other settings in force.
    pub(crate) fn enter(self) -> Scope {
        ExecutionPolicy {
            mode: self,
            ..POLICY.get()
        }
        .enter()
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        POLICY.set(self.previous);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_archives_install_their_own_mode_and_restore_the_caller() {
        for outer in [DecodeMode::Auto, DecodeMode::Adaptive, DecodeMode::Serial] {
            let _outer = outer.enter();
            for inner in [DecodeMode::Auto, DecodeMode::Adaptive, DecodeMode::Serial] {
                {
                    let _inner = inner.enter();
                    assert_eq!(POLICY.get().mode, inner);
                }
                assert_eq!(POLICY.get().mode, outer);
            }
        }
        assert_eq!(POLICY.get(), ExecutionPolicy::DEFAULT);
    }

    #[test]
    fn nested_archives_install_their_own_execution_policy_and_restore_the_caller() {
        let mut policies = Vec::new();
        for mode in [DecodeMode::Auto, DecodeMode::Serial] {
            for threads in [0, 1, 2, 3] {
                for inline_hashing in [false, true] {
                    policies.push(ExecutionPolicy {
                        mode,
                        max_decode_threads: NonZeroUsize::new(threads),
                        inline_hashing,
                    });
                }
            }
        }
        let check = |policy: ExecutionPolicy| {
            let cap = policy.max_decode_threads.map(NonZeroUsize::get);
            assert_eq!(POLICY.get(), policy);
            assert_eq!(
                serial(),
                policy.mode == DecodeMode::Serial || cap == Some(1)
            );
            assert_eq!(max_decode_threads(), cap.unwrap_or(usize::MAX));
            assert_eq!(inline_hashing(), policy.inline_hashing);
        };
        for &outer in &policies {
            let _outer = outer.enter();
            for &inner in &policies {
                {
                    let _inner = inner.enter();
                    check(inner);
                    // A round decoded inline changes the mode and nothing else.
                    let _round = DecodeMode::Serial.enter();
                    check(ExecutionPolicy {
                        mode: DecodeMode::Serial,
                        ..inner
                    });
                }
                check(outer);
            }
        }
        assert_eq!(POLICY.get(), ExecutionPolicy::DEFAULT);
    }

    #[test]
    fn serial_scope_is_nested_thread_local_and_unwind_safe() {
        assert!(!serial());
        let result = std::panic::catch_unwind(|| {
            let _serial = DecodeMode::Serial.enter();
            assert!(serial());
            {
                let _auto = DecodeMode::Auto.enter();
                assert!(!serial());
            }
            assert!(serial());
            assert!(!std::thread::spawn(serial).join().unwrap());
            panic!("exercise restoration");
        });
        assert!(result.is_err());
        assert!(!serial());
    }
}
