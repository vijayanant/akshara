#![deny(unsafe_code)]

use proc_macro::TokenStream;
use quote::quote;
use syn::{parse_macro_input, Data, DeriveInput, Fields};

fn is_lazy_field_type(ty: &syn::Type) -> bool {
    if let syn::Type::Path(type_path) = ty {
        if let Some(segment) = type_path.path.segments.last() {
            return segment.ident == "LazyField";
        }
    }
    false
}

/// `#[derive(AksharaDocument)]` automatically generates the physical layout
/// schema for a struct, mapping its fields to Merkle-DAG coordinates.
#[proc_macro_derive(AksharaDocument, attributes(block, collection, lazy, chunked))]
#[allow(clippy::too_many_lines)]
pub fn derive_akshara_document(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    let name = &input.ident;

    // 1. Identify all fields and their physical modes
    let fields = match &input.data {
        Data::Struct(data) => match &data.fields {
            Fields::Named(fields) => &fields.named,
            _ => panic!("AksharaDocument only supports structs with named fields."),
        },
        _ => panic!("AksharaDocument only supports structs."),
    };

    let mut field_descriptors = Vec::new();
    let mut serialize_calls = Vec::new();
    let mut deserialize_calls = Vec::new();

    let mut inline_struct_fields = Vec::new();
    let mut inline_serialize_inits = Vec::new();
    let mut all_field_reconstructs = Vec::new();

    for field in fields {
        let field_ident = field.ident.as_ref().unwrap();
        let field_name = field_ident.to_string();
        let field_ty = &field.ty;

        let mut explicit_mode = None;
        let mut is_lazy = false;
        let mut adapter = None;

        for attr in &field.attrs {
            if attr.path().is_ident("collection") {
                explicit_mode = Some(quote!(::akshara::schema::BlockMode::Collection));
                adapter = Some(quote!(::akshara::layout::CollectionLayout));
            } else if attr.path().is_ident("lazy") {
                is_lazy = true;
            } else if attr.path().is_ident("chunked") {
                let mut strategy_sentences = false;
                if let syn::Meta::List(_) = &attr.meta {
                    attr.parse_nested_meta(|meta| {
                        if meta.path.is_ident("sentences") {
                            strategy_sentences = true;
                            Ok(())
                        } else if meta.path.is_ident("bytes") {
                            Ok(())
                        } else {
                            Err(meta.error("unsupported #[chunked(...)] strategy; expected `bytes` or `sentences`"))
                        }
                    })
                    .expect("invalid #[chunked(...)] attribute");
                }
                if strategy_sentences {
                    explicit_mode = Some(quote!(::akshara::schema::BlockMode::CollaborativeText));
                    adapter = Some(quote!(::akshara::layout::TextLayout));
                } else {
                    explicit_mode = Some(quote!(::akshara::schema::BlockMode::Chunked));
                    adapter = Some(quote!(::akshara::layout::ChunkedLayout));
                }
            } else if attr.path().is_ident("block") {
                explicit_mode = Some(quote!(::akshara::schema::BlockMode::Block));
                adapter = Some(quote!(::akshara::layout::StandaloneLayout));
            }
        }

        let is_lazy_field = is_lazy_field_type(field_ty);
        let is_split_or_lazy = explicit_mode.is_some() || is_lazy_field;

        let mode = explicit_mode.unwrap_or_else(|| {
            if is_lazy_field || is_lazy {
                quote!(::akshara::schema::BlockMode::Block)
            } else {
                quote!(::akshara::schema::BlockMode::Inline)
            }
        });
        let adapter = adapter.unwrap_or(quote!(::akshara::layout::StandaloneLayout));

        field_descriptors.push(quote! {
            ::akshara::schema::FieldDescriptor {
                path: #field_name.to_string(),
                mode: #mode,
                is_lazy: #is_lazy,
            }
        });

        if is_lazy_field {
            serialize_calls.push(quote! {
                if let Some(val) = self.#field_ident.value() {
                    let field_path = format!("{}/{}", doc_path, #field_name);
                    let addr = #adapter::serialize(
                        val,
                        graph_id,
                        key,
                        signer,
                        store,
                        &field_path,
                    )
                    .await?;
                    fields.push((#field_name.to_string(), addr));
                }
            });
            deserialize_calls.push(quote! {
                let field_path = format!("{}/{}", doc_path, #field_name);
                let walker = ::akshara_aadhaara::GraphWalker::new(store);
                if let Ok(address) = walker.resolve_path(graph_id, *content_root, &field_path, key).await {
                    self.#field_ident.set_address(address);
                }
            });
            all_field_reconstructs.push(quote! {
                #field_ident: ::akshara::schema::LazyField::new(#field_name.to_string())
            });
        } else if is_split_or_lazy {
            serialize_calls.push(quote! {
                let field_path = format!("{}/{}", doc_path, #field_name);
                let addr = #adapter::serialize(
                    &self.#field_ident,
                    graph_id,
                    key,
                    signer,
                    store,
                    &field_path,
                )
                .await?;
                fields.push((#field_name.to_string(), addr));
            });

            deserialize_calls.push(quote! {
                let field_path = format!("{}/{}", doc_path, #field_name);
                let walker = ::akshara_aadhaara::GraphWalker::new(store);
                if let Ok(address) = walker.resolve_path(graph_id, *content_root, &field_path, key).await {
                    self.#field_ident = #adapter::deserialize(
                        &address,
                        graph_id,
                        key,
                        store,
                    )
                    .await?;
                }
            });
            all_field_reconstructs.push(quote! {
                #field_ident: ::core::default::Default::default()
            });
        } else {
            // Un-annotated inline field: grouped into `.akshara.document`
            inline_struct_fields.push(quote! {
                #field_ident: #field_ty
            });
            inline_serialize_inits.push(quote! {
                #field_ident: &self.#field_ident
            });
            all_field_reconstructs.push(quote! {
                #field_ident: inline.#field_ident
            });
        }
    }

    let inline_borrow_fields: Vec<_> = fields
        .iter()
        .filter(|f| {
            let is_lazy_field = is_lazy_field_type(&f.ty);
            let has_explicit = f.attrs.iter().any(|a| {
                a.path().is_ident("collection")
                    || a.path().is_ident("chunked")
                    || a.path().is_ident("block")
            });
            !has_explicit && !is_lazy_field
        })
        .map(|f| {
            let ident = f.ident.as_ref().unwrap();
            let ty = &f.ty;
            quote!(#ident: &'a #ty)
        })
        .collect();

    let to_bytes_impl = if inline_borrow_fields.is_empty() {
        quote! {
            fn to_bytes(&self) -> Result<Vec<u8>, ::akshara_aadhaara::AksharaError> {
                ::akshara_aadhaara::to_canonical_bytes(&())
            }
        }
    } else {
        quote! {
            fn to_bytes(&self) -> Result<Vec<u8>, ::akshara_aadhaara::AksharaError> {
                #[derive(::serde::Serialize)]
                struct __AksharaInline<'a> {
                    #(#inline_borrow_fields),*
                }
                let inline = __AksharaInline {
                    #(#inline_serialize_inits),*
                };
                ::akshara_aadhaara::to_canonical_bytes(&inline)
            }
        }
    };

    let from_bytes_impl = if inline_struct_fields.is_empty() {
        quote! {
            fn from_bytes(bytes: &[u8]) -> Result<Self, ::akshara_aadhaara::AksharaError> {
                let _: () = ::akshara_aadhaara::from_canonical_bytes(bytes)?;
                Ok(Self {
                    #(#all_field_reconstructs),*
                })
            }
        }
    } else {
        quote! {
            fn from_bytes(bytes: &[u8]) -> Result<Self, ::akshara_aadhaara::AksharaError> {
                #[derive(::serde::Serialize, ::serde::Deserialize)]
                struct __AksharaInlineOwned {
                    #(#inline_struct_fields),*
                }
                let inline: __AksharaInlineOwned = ::akshara_aadhaara::from_canonical_bytes(bytes)?;
                Ok(Self {
                    #(#all_field_reconstructs),*
                })
            }
        }
    };

    // 2. Generate the Trait implementation
    let expanded = quote! {
        #[::async_trait::async_trait]
        impl ::akshara::schema::AksharaDocument for #name {
            fn schema() -> ::akshara::schema::DocumentSchema {
                ::akshara::schema::DocumentSchema {
                    type_name: stringify!(#name).to_string(),
                    version: 1,
                    fields: vec![
                        #(#field_descriptors),*
                    ],
                }
            }

            #to_bytes_impl

            #from_bytes_impl

            async fn serialize_fields<S: ::akshara_aadhaara::GraphStore + ?Sized>(
                &self,
                graph_id: &::akshara_aadhaara::GraphId,
                key: &::akshara_aadhaara::GraphKey,
                signer: &::akshara_aadhaara::SecretIdentity,
                store: &S,
                doc_path: &str,
            ) -> Result<Vec<(String, ::akshara_aadhaara::Address)>, ::akshara_aadhaara::AksharaError> {
                use ::akshara::layout::BlockLayout;
                let mut fields = Vec::new();
                #(#serialize_calls)*
                Ok(fields)
            }

            async fn deserialize_fields<S: ::akshara_aadhaara::GraphStore + ?Sized>(
                &mut self,
                graph_id: &::akshara_aadhaara::GraphId,
                key: &::akshara_aadhaara::GraphKey,
                store: &S,
                doc_path: &str,
                content_root: &::akshara_aadhaara::BlockId,
            ) -> Result<(), ::akshara_aadhaara::AksharaError> {
                use ::akshara::layout::BlockLayout;
                #(#deserialize_calls)*
                Ok(())
            }
        }
    };

    TokenStream::from(expanded)
}
