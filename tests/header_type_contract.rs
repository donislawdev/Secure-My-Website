//! Compile-time trait exclusions, independent of header constructors.

use audit_core::headers::{HeaderBlock, HeaderLookup, HeaderValues, RawHeaderField};

// A forbidden implementation makes the marker parameter ambiguous.
// Every assertion is type checked without constructing or formatting raw input.
macro_rules! assert_not_impl {
    ($type:ty, $bound:path) => {
        const _: fn() = || {
            trait AmbiguousIfImplemented<Marker> {
                fn check() {}
            }
            impl<T: ?Sized> AmbiguousIfImplemented<()> for T {}
            struct Implemented;
            impl<T: ?Sized + $bound> AmbiguousIfImplemented<Implemented> for T {}

            let _ = <$type as AmbiguousIfImplemented<_>>::check;
        };
    };
}

assert_not_impl!(RawHeaderField<'static>, core::fmt::Debug);
assert_not_impl!(HeaderBlock<'static>, core::fmt::Debug);
assert_not_impl!(HeaderValues<'static>, core::fmt::Debug);
assert_not_impl!(HeaderLookup<'static>, core::fmt::Debug);
assert_not_impl!(HeaderLookup<'static>, Iterator);
