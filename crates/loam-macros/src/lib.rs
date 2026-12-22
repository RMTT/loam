//! Procedural macro `#[collection(...)]` for Loam CRDT **Document**s.

use proc_macro::TokenStream;
use proc_macro_crate::{FoundCrate, crate_name};
use proc_macro2::Span;
use quote::quote;
use syn::parse::{Parse, ParseStream};
use syn::punctuated::Punctuated;
use syn::{
    Data, DeriveInput, Fields, GenericArgument, Ident, LitBool, LitStr, PathArguments, Token, Type,
    parse_macro_input,
};

/// Declares a Loam **Document** **Collection** projected onto a SQL **Present Table**
/// (`replicated = true` by default).
///
/// Loam manages the primary key automatically in column `_id` so domain structs contain only
/// domain fields. Pass `replicated = false` to persist **Document**s locally in SQLite without
/// emitting CRDT **EventBlock**s or **MST** entries.
///
/// # Macro Arguments
/// - `"collection_name"` (or `name = "..."` / `collection = "..."`) — sets the **Collection**
///   name; defaults to the lowercase struct name.
/// - `replicated = false` — marks the **Collection** local-only (`true` by default).
/// - `scope = "<field>"` — declares an immutable plaintext routing **Scope** field on a replicated
///   **Collection** (must reference a non-nullable `String` or `Id<T>` field, not `_id` or
///   `_loam_*`).
/// - `index("idx_name", "field1", "field2")` — adds a non-unique secondary B-tree index.
///
/// # Field Attributes
/// - `#[loam(index)]` — creates a single-field non-unique index `idx_<collection>_<field>`.
///
/// # Examples
///
/// ```ignore
/// use loam::collection;
///
/// #[collection("projects")]
/// #[derive(Debug, Clone, PartialEq)]
/// struct Project {
///     #[loam(index)]
///     code: String,
///     name: String,
/// }
///
/// #[collection("tasks", scope = "project_id")]
/// #[derive(Debug, Clone, PartialEq)]
/// struct Task {
///     project_id: loam::Id<Project>,
///     title: String,
/// }
///
/// #[collection("ui_drafts", replicated = false)]
/// #[derive(Debug, Clone, PartialEq)]
/// struct UiDraft {
///     body: String,
/// }
/// ```
///
/// Secondary `UNIQUE`, `FOREIGN KEY`, reserved `_id`/`_loam_*` fields, and invalid `scope`
/// declarations fail at compile time:
///
/// ```compile_fail
/// use loam_macros::collection;
///
/// #[collection("bad_unique")]
/// struct BadUnique {
///     #[loam(unique)]
///     email: String,
/// }
/// ```
///
/// ```compile_fail
/// use loam_macros::collection;
///
/// #[collection("bad_fk")]
/// struct BadFk {
///     #[loam(foreign_key = "users._id")]
///     user_id: String,
/// }
/// ```
///
/// ```compile_fail
/// use loam_macros::collection;
///
/// #[collection("bad_reserved_id")]
/// struct BadReservedId {
///     _id: String,
///     name: String,
/// }
/// ```
///
/// ```compile_fail
/// use loam_macros::collection;
///
/// #[collection("bad_reserved_loam")]
/// struct BadReservedLoam {
///     _loam_hlc: Vec<u8>,
///     name: String,
/// }
/// ```
///
/// ```compile_fail
/// use loam_macros::collection;
///
/// #[collection("bad_scope_local", replicated = false, scope = "project_id")]
/// struct BadScopeLocal {
///     project_id: String,
/// }
/// ```
///
/// ```compile_fail
/// use loam_macros::collection;
///
/// #[collection("bad_scope_missing", scope = "missing_field")]
/// struct BadScopeMissing {
///     title: String,
/// }
/// ```
///
/// ```compile_fail
/// use loam_macros::collection;
///
/// #[collection("bad_scope_option", scope = "project_id")]
/// struct BadScopeOption {
///     project_id: Option<String>,
/// }
/// ```
///
/// ```compile_fail
/// use loam_macros::collection;
///
/// #[collection("bad_scope_non_text", scope = "project_id")]
/// struct BadScopeNonText {
///     project_id: i64,
/// }
/// ```
///
/// ```compile_fail
/// use loam_macros::collection;
///
/// #[collection("bad_scope_id", scope = "_id")]
/// struct BadScopeId {
///     title: String,
/// }
/// ```
///
/// ```compile_fail
/// use loam_macros::collection;
///
/// #[collection("bad_scope_loam", scope = "_loam_hlc")]
/// struct BadScopeLoam {
///     title: String,
/// }
/// ```
#[proc_macro_attribute]
pub fn collection(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args = parse_macro_input!(attr as CollectionAttrArgs);
    let mut ast = parse_macro_input!(item as DeriveInput);
    match expand_collection_attr(args, &mut ast) {
        Ok(tokens) => tokens.into(),
        Err(err) => err.to_compile_error().into(),
    }
}

#[derive(Default)]
struct CollectionAttrArgs {
    name: Option<String>,
    replicated: Option<bool>,
    scope: Option<(LitStr, String)>,
    indexes: Vec<(String, Vec<String>)>,
}

impl Parse for CollectionAttrArgs {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut out = Self::default();
        let mut first = true;
        while !input.is_empty() {
            if !first {
                input.parse::<Token![,]>()?;
                if input.is_empty() {
                    break;
                }
            }
            first = false;

            if input.peek(LitStr) {
                let s: LitStr = input.parse()?;
                if out.name.is_some() {
                    return Err(syn::Error::new_spanned(
                        s,
                        "duplicate collection name in #[collection(...)]",
                    ));
                }
                out.name = Some(s.value());
                continue;
            }

            let key: Ident = input.parse()?;
            if key == "name" || key == "collection" {
                input.parse::<Token![=]>()?;
                let s: LitStr = input.parse()?;
                if out.name.is_some() {
                    return Err(syn::Error::new_spanned(
                        s,
                        "duplicate collection name in #[collection(...)]",
                    ));
                }
                out.name = Some(s.value());
            } else if key == "replicated" {
                input.parse::<Token![=]>()?;
                let b: LitBool = input.parse()?;
                if out.replicated.is_some() {
                    return Err(syn::Error::new_spanned(
                        b,
                        "duplicate replicated option in #[collection(...)]",
                    ));
                }
                out.replicated = Some(b.value());
            } else if key == "scope" {
                input.parse::<Token![=]>()?;
                let s: LitStr = input.parse()?;
                if out.scope.is_some() {
                    return Err(syn::Error::new_spanned(
                        s,
                        "duplicate scope option in #[collection(...)]",
                    ));
                }
                let val = s.value();
                out.scope = Some((s, val));
            } else if key == "index" {
                let content;
                syn::parenthesized!(content in input);
                out.indexes.push(parse_index_args(&content)?);
            } else {
                return Err(syn::Error::new_spanned(
                    key,
                    "unsupported argument in #[collection(...)]; expected \"name\", replicated = bool, scope = \"field\", or index(...)",
                ));
            }
        }
        Ok(out)
    }
}

fn parse_index_args(content: ParseStream<'_>) -> syn::Result<(String, Vec<String>)> {
    let args: Punctuated<LitStr, Token![,]> =
        content.parse_terminated(|input| input.parse::<LitStr>(), Token![,])?;
    let mut iter = args.into_iter();
    let Some(idx_name) = iter.next() else {
        return Err(content.error("index(\"name\", \"field\", ...) requires an index name"));
    };
    let fields: Vec<String> = iter.map(|s| s.value()).collect();
    if fields.is_empty() {
        return Err(content.error("index(...) requires at least one field name"));
    }
    Ok((idx_name.value(), fields))
}

fn expand_collection_attr(
    args: CollectionAttrArgs,
    ast: &mut DeriveInput,
) -> syn::Result<proc_macro2::TokenStream> {
    let impl_tokens = impl_document(ast, args)?;
    if let Data::Struct(data_struct) = &mut ast.data
        && let Fields::Named(fields_named) = &mut data_struct.fields
    {
        for field in &mut fields_named.named {
            field.attrs.retain(|attr| !attr.path().is_ident("loam"));
        }
    }
    Ok(quote! {
        #ast
        #impl_tokens
    })
}

fn resolve_runtime_crate() -> proc_macro2::TokenStream {
    match crate_name("loam") {
        Ok(FoundCrate::Itself) => quote!(::loam),
        Ok(FoundCrate::Name(name)) => {
            let ident = Ident::new(&name, Span::call_site());
            quote!(::#ident)
        }
        Err(_) => match crate_name("loam-db") {
            Ok(FoundCrate::Itself) => quote!(crate),
            Ok(FoundCrate::Name(name)) => {
                let ident = Ident::new(&name, Span::call_site());
                quote!(::#ident)
            }
            Err(_) => quote!(::loam),
        },
    }
}

fn impl_document(
    ast: &DeriveInput,
    args: CollectionAttrArgs,
) -> syn::Result<proc_macro2::TokenStream> {
    let rt = resolve_runtime_crate();
    let struct_name = &ast.ident;
    let (impl_generics, ty_generics, where_clause) = ast.generics.split_for_impl();
    let collection_name = args
        .name
        .unwrap_or_else(|| struct_name.to_string().to_lowercase());
    let replicated = args.replicated.unwrap_or(true);
    let scope = args.scope;
    let struct_indexes = args.indexes;

    for attr in &ast.attrs {
        if attr.path().is_ident("loam") {
            return Err(syn::Error::new_spanned(
                attr,
                "struct-level #[loam(...)] is unsupported; pass options directly to #[collection(...)]",
            ));
        }
    }

    let Data::Struct(data_struct) = &ast.data else {
        return Err(syn::Error::new_spanned(
            ast,
            "#[collection] can only be applied to structs",
        ));
    };

    let Fields::Named(fields_named) = &data_struct.fields else {
        return Err(syn::Error::new_spanned(
            ast,
            "#[collection] requires named struct fields",
        ));
    };

    if fields_named.named.is_empty() {
        return Err(syn::Error::new_spanned(
            ast,
            "#[collection] requires at least one domain field",
        ));
    }

    let mut field_builders = Vec::new();
    let mut idx_builders = Vec::new();
    let mut to_field_inserts = Vec::new();
    let mut from_row_fields = Vec::new();
    let mut parsed_fields: Vec<(String, bool, bool)> = Vec::new();

    for (idx, field) in fields_named.named.iter().enumerate() {
        let col_idx = idx + 1;
        let f_ident = field.ident.clone().expect("named field");
        let raw_name = f_ident.to_string();
        let f_name = raw_name.strip_prefix("r#").unwrap_or(&raw_name);

        if f_name == "_id" {
            return Err(syn::Error::new_spanned(
                &f_ident,
                "field name '_id' is reserved for Loam's primary key column",
            ));
        }
        if f_name.to_ascii_lowercase().starts_with("_loam_") {
            return Err(syn::Error::new_spanned(
                &f_ident,
                "field names prefixed with '_loam_' are reserved for Loam's internal CRDT metadata columns",
            ));
        }

        let mut is_indexed = false;

        for attr in &field.attrs {
            if attr.path().is_ident("loam") {
                attr.parse_nested_meta(|meta| {
                    if meta.path.is_ident("index") {
                        is_indexed = true;
                        Ok(())
                    } else if meta.path.is_ident("id") {
                        Err(meta.error(
                            "#[loam(id)] is not supported; Loam manages the '_id' primary key automatically",
                        ))
                    } else if meta.path.is_ident("unique") || meta.path.is_ident("foreign_key") {
                        Err(meta.error(
                            "Present Tables forbid secondary UNIQUE and FOREIGN KEY constraints (ADR 0002)",
                        ))
                    } else {
                        Err(meta.error("unknown #[loam(...)] field attribute"))
                    }
                })?;
            }
        }

        if is_indexed {
            let auto_idx_name = format!("idx_{collection_name}_{f_name}");
            idx_builders.push(quote! {
                .index(#rt::IndexDef::new(#auto_idx_name, vec![#f_name]))
            });
        }

        let classified = classify_field_type(&rt, &f_ident, col_idx, &field.ty)?;
        let field_type_expr = classified.field_type_expr;
        let nullable = classified.nullable;
        let to_val_expr = classified.to_val_expr;
        let from_row_expr = classified.from_row_expr;
        parsed_fields.push((f_name.to_owned(), classified.is_text, nullable));

        field_builders.push(quote! {
            .field(#rt::FieldDef::new(#f_name, #field_type_expr, #nullable))
        });

        to_field_inserts.push(quote! {
            map.insert(#f_name.to_owned(), #to_val_expr);
        });

        from_row_fields.push(quote! {
            #f_ident: #from_row_expr
        });
    }

    for (idx_name, fields) in struct_indexes {
        idx_builders.push(quote! {
            .index(#rt::IndexDef::new(#idx_name, vec![#(#fields),*]))
        });
    }

    let scope_builder = if let Some((scope_lit, scope_name)) = scope {
        if !replicated {
            return Err(syn::Error::new_spanned(
                scope_lit,
                "scope is only supported on replicated Collections (replicated = true)",
            ));
        }
        if scope_name.is_empty() {
            return Err(syn::Error::new_spanned(
                scope_lit,
                "scope field name cannot be empty",
            ));
        }
        if scope_name.eq_ignore_ascii_case("_id")
            || scope_name.to_ascii_lowercase().starts_with("_loam_")
        {
            return Err(syn::Error::new_spanned(
                scope_lit,
                format!("scope field '{scope_name}' cannot reference a reserved column"),
            ));
        }
        let Some((_, is_text, nullable)) = parsed_fields
            .iter()
            .find(|(name, _, _)| name == &scope_name)
        else {
            return Err(syn::Error::new_spanned(
                scope_lit,
                format!("scope references unknown field '{scope_name}'"),
            ));
        };
        if *nullable {
            return Err(syn::Error::new_spanned(
                scope_lit,
                format!(
                    "scope field '{scope_name}' must be non-nullable (Option<T> is not allowed)"
                ),
            ));
        }
        if !*is_text {
            return Err(syn::Error::new_spanned(
                scope_lit,
                format!("scope field '{scope_name}' must have Text type (String or Id<T>)"),
            ));
        }
        quote!(.scope_field(#scope_name))
    } else {
        quote!()
    };

    Ok(quote! {
        impl #impl_generics #struct_name #ty_generics #where_clause {
            /// Constructs a typed `Id<Self>` addressing `id` in this **Collection**.
            #[must_use]
            pub fn id(id: impl ::std::convert::Into<::std::string::String>) -> #rt::Id<Self> {
                <#struct_name #ty_generics as #rt::Document>::id(id)
            }
        }

        impl #impl_generics #rt::CollectionName for #struct_name #ty_generics #where_clause {
            fn collection_name() -> &'static str {
                #collection_name
            }
        }

        impl #impl_generics #rt::Document for #struct_name #ty_generics #where_clause {
            fn is_replicated() -> bool {
                #replicated
            }

            fn schema() -> #rt::CollectionSchema {
                #rt::CollectionSchema::new(#collection_name)
                    .with_replicated(#replicated)
                    #scope_builder
                    #(#field_builders)*
                    #(#idx_builders)*
            }

            fn to_fields(&self) -> ::std::collections::BTreeMap<::std::string::String, #rt::Value> {
                let mut map = ::std::collections::BTreeMap::new();
                #(#to_field_inserts)*
                map
            }

            fn from_sql_row(row: &#rt::rusqlite::Row<'_>) -> #rt::rusqlite::Result<Self> {
                Ok(Self {
                    #(#from_row_fields),*
                })
            }
        }
    })
}

#[derive(Clone, Copy)]
enum FieldKind<'a> {
    String,
    I64,
    I32,
    Bool,
    F64,
    Bytes,
    Map(&'a Type),
    TypedId(&'a Type),
}

fn single_type_arg(args: &PathArguments) -> Option<&Type> {
    let PathArguments::AngleBracketed(bracketed) = args else {
        return None;
    };
    if bracketed.args.len() != 1 {
        return None;
    }
    match bracketed.args.first()? {
        GenericArgument::Type(inner) => Some(inner),
        _ => None,
    }
}

fn unwrap_option_type(ty: &Type) -> Option<&Type> {
    let Type::Path(tp) = ty else {
        return None;
    };
    let last = tp.path.segments.last()?;
    if last.ident != "Option" {
        return None;
    }
    single_type_arg(&last.arguments)
}

fn parse_field_kind(ty: &Type) -> Option<FieldKind<'_>> {
    let Type::Path(tp) = ty else {
        return None;
    };
    let last = tp.path.segments.last()?;
    match last.ident.to_string().as_str() {
        "String" if matches!(last.arguments, PathArguments::None) => Some(FieldKind::String),
        "i64" if matches!(last.arguments, PathArguments::None) => Some(FieldKind::I64),
        "i32" if matches!(last.arguments, PathArguments::None) => Some(FieldKind::I32),
        "bool" if matches!(last.arguments, PathArguments::None) => Some(FieldKind::Bool),
        "f64" if matches!(last.arguments, PathArguments::None) => Some(FieldKind::F64),
        "LoamMap" => match &last.arguments {
            PathArguments::None => Some(FieldKind::Map(ty)),
            PathArguments::AngleBracketed(bracketed)
                if (1..=2).contains(&bracketed.args.len())
                    && bracketed
                        .args
                        .iter()
                        .all(|arg| matches!(arg, GenericArgument::Type(_))) =>
            {
                Some(FieldKind::Map(ty))
            }
            _ => None,
        },
        "Id" => single_type_arg(&last.arguments).map(FieldKind::TypedId),
        "Vec" => {
            if let Some(Type::Path(inner_tp)) = single_type_arg(&last.arguments)
                && inner_tp
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "u8" && matches!(s.arguments, PathArguments::None))
            {
                return Some(FieldKind::Bytes);
            }
            None
        }
        _ => None,
    }
}

struct ClassifiedField {
    field_type_expr: proc_macro2::TokenStream,
    is_text: bool,
    nullable: bool,
    to_val_expr: proc_macro2::TokenStream,
    from_row_expr: proc_macro2::TokenStream,
}

fn classify_field_type(
    rt: &proc_macro2::TokenStream,
    f_ident: &Ident,
    col_idx: usize,
    ty: &Type,
) -> syn::Result<ClassifiedField> {
    let (inner_ty, is_option) = match unwrap_option_type(ty) {
        Some(inner) => (inner, true),
        None => (ty, false),
    };
    let Some(kind) = parse_field_kind(inner_ty) else {
        return Err(syn::Error::new_spanned(
            ty,
            "unsupported field type in #[collection] (supported: String, i64, i32, bool, f64, Vec<u8>, LoamMap / LoamMap<K, V>, Id<T>, Option<T>)",
        ));
    };

    let is_text = matches!(kind, FieldKind::String | FieldKind::TypedId(_));
    let field_ty = match &kind {
        FieldKind::String | FieldKind::TypedId(_) => quote!(#rt::FieldType::Text),
        FieldKind::I64 | FieldKind::I32 => quote!(#rt::FieldType::Integer),
        FieldKind::Bool => quote!(#rt::FieldType::Bool),
        FieldKind::F64 => quote!(#rt::FieldType::Real),
        FieldKind::Bytes => quote!(#rt::FieldType::Bytes),
        FieldKind::Map(_) => quote!(#rt::FieldType::Map),
    };

    let val_ident = Ident::new("__loam_val", Span::call_site());
    let wrap_val = match &kind {
        FieldKind::String => quote!(#rt::Value::Text(#val_ident.clone())),
        FieldKind::I64 => quote!(#rt::Value::Integer(*#val_ident)),
        FieldKind::I32 => quote!(#rt::Value::Integer(::std::convert::From::from(*#val_ident))),
        FieldKind::Bool => quote!(#rt::Value::Bool(*#val_ident)),
        FieldKind::F64 => quote!(#rt::Value::Real(*#val_ident)),
        FieldKind::Bytes => quote!(#rt::Value::Bytes(#val_ident.clone())),
        FieldKind::Map(_) => quote!(#rt::Value::Map(#rt::LoamMap::to_untyped(#val_ident))),
        FieldKind::TypedId(_) => quote!(#rt::Value::Text(#val_ident.as_str().to_owned())),
    };

    let to_val = if is_option {
        quote! {
            match &self.#f_ident {
                ::std::option::Option::Some(#val_ident) => #wrap_val,
                ::std::option::Option::None => #rt::Value::Null,
            }
        }
    } else {
        quote! {{
            let #val_ident = &self.#f_ident;
            #wrap_val
        }}
    };

    let parse_map_bytes = |map_ty: &Type| {
        quote! {
            |__loam_blob: ::std::vec::Vec<u8>| {
                <#map_ty>::from_bytes(&__loam_blob).map_err(|e| {
                    #rt::rusqlite::Error::FromSqlConversionFailure(
                        #col_idx,
                        #rt::rusqlite::types::Type::Blob,
                        ::std::boxed::Box::new(e),
                    )
                })
            }
        }
    };
    let from_row = match (&kind, is_option) {
        (FieldKind::Bool, false) => quote!(row.get::<_, i64>(#col_idx)? != 0),
        (FieldKind::Bool, true) => {
            quote!(row.get::<_, ::std::option::Option<i64>>(#col_idx)?.map(|v| v != 0))
        }
        (FieldKind::Map(map_ty), false) => {
            let parser = parse_map_bytes(map_ty);
            quote!((#parser)(row.get::<_, ::std::vec::Vec<u8>>(#col_idx)?)?)
        }
        (FieldKind::Map(map_ty), true) => {
            let parser = parse_map_bytes(map_ty);
            quote!(row.get::<_, ::std::option::Option<::std::vec::Vec<u8>>>(#col_idx)?.map(#parser).transpose()?)
        }
        (FieldKind::TypedId(target_ty), false) => {
            quote!(<#target_ty as #rt::Document>::id(row.get::<_, ::std::string::String>(#col_idx)?))
        }
        (FieldKind::TypedId(target_ty), true) => {
            quote!(row.get::<_, ::std::option::Option<::std::string::String>>(#col_idx)?.map(<#target_ty as #rt::Document>::id))
        }
        _ => quote!(row.get(#col_idx)?),
    };

    Ok(ClassifiedField {
        field_type_expr: field_ty,
        is_text,
        nullable: is_option,
        to_val_expr: to_val,
        from_row_expr: from_row,
    })
}
