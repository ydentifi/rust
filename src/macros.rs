//! The macro that declares the SDK's enums of the API's wire values.

/// Declares an enum of an API enum's values. Each named variant stands for
/// one wire value, and `Unknown` holds a value this SDK does not name, as a
/// newer server may send. `Display` prints the name of the value the variant
/// stands for, the name the other Ydentifi SDKs print, such as `APPROVED`, or
/// `UNKNOWN_<n>` for a value the SDK does not name; `Unknown(n)` of a named
/// value prints that value's name, as it is sent as that value. `From<i32>`
/// never returns `Unknown` for a value the SDK names, and `Unknown(n)` of a
/// named value is not equal to its variant, as it matches a different
/// pattern.
macro_rules! wire_enum {
    (
        $(#[$meta:meta])*
        $name:ident {
            $(
                $(#[$variant_meta:meta])*
                $variant:ident = $value:literal => $label:literal,
            )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum $name {
            $(
                $(#[$variant_meta])*
                $variant,
            )+
            /// A value this version of the SDK does not name.
            Unknown(i32),
        }

        /// Returns the variant of a value the API carries.
        impl From<i32> for $name {
            fn from(value: i32) -> Self {
                match value {
                    $($value => Self::$variant,)+
                    other => Self::Unknown(other),
                }
            }
        }

        /// Returns the value as the API carries it.
        impl From<$name> for i32 {
            fn from(value: $name) -> i32 {
                match value {
                    $($name::$variant => $value,)+
                    $name::Unknown(value) => value,
                }
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                match Self::from(i32::from(*self)) {
                    $(Self::$variant => f.write_str($label),)+
                    Self::Unknown(value) => write!(f, "UNKNOWN_{value}"),
                }
            }
        }
    };
}
