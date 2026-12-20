// GENERATED CODE - DO NOT MODIFY BY HAND
// coverage:ignore-file
// ignore_for_file: type=lint, type=warning, deprecated_member_use, deprecated_member_use_from_same_package
// ignore_for_file: unused_element, deprecated_member_use, deprecated_member_use_from_same_package, use_function_type_syntax_for_parameters, unnecessary_const, avoid_init_to_null, invalid_override_different_default_values_named, prefer_expression_function_bodies, annotate_overrides, invalid_annotation_target, unnecessary_question_mark

part of 'api.dart';

// **************************************************************************
// FreezedGenerator
// **************************************************************************

// GENERATED CODE - DO NOT MODIFY BY HAND
// dart format off
T _$identity<T>(T value) => value;
/// @nodoc
mixin _$BridgeEventDto {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is BridgeEventDto);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'BridgeEventDto()';
}


}

/// @nodoc
class $BridgeEventDtoCopyWith<$Res>  {
$BridgeEventDtoCopyWith(BridgeEventDto _, $Res Function(BridgeEventDto) __);
}


/// Adds pattern-matching-related methods to [BridgeEventDto].
extension BridgeEventDtoPatterns on BridgeEventDto {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( BridgeEventDto_TransferUpdated value)?  transferUpdated,TResult Function( BridgeEventDto_GroupUpdated value)?  groupUpdated,TResult Function( BridgeEventDto_ContactAdded value)?  contactAdded,TResult Function( BridgeEventDto_NodeStatusChanged value)?  nodeStatusChanged,TResult Function( BridgeEventDto_ErrorOccurred value)?  errorOccurred,required TResult orElse(),}){
final _that = this;
switch (_that) {
case BridgeEventDto_TransferUpdated() when transferUpdated != null:
return transferUpdated(_that);case BridgeEventDto_GroupUpdated() when groupUpdated != null:
return groupUpdated(_that);case BridgeEventDto_ContactAdded() when contactAdded != null:
return contactAdded(_that);case BridgeEventDto_NodeStatusChanged() when nodeStatusChanged != null:
return nodeStatusChanged(_that);case BridgeEventDto_ErrorOccurred() when errorOccurred != null:
return errorOccurred(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( BridgeEventDto_TransferUpdated value)  transferUpdated,required TResult Function( BridgeEventDto_GroupUpdated value)  groupUpdated,required TResult Function( BridgeEventDto_ContactAdded value)  contactAdded,required TResult Function( BridgeEventDto_NodeStatusChanged value)  nodeStatusChanged,required TResult Function( BridgeEventDto_ErrorOccurred value)  errorOccurred,}){
final _that = this;
switch (_that) {
case BridgeEventDto_TransferUpdated():
return transferUpdated(_that);case BridgeEventDto_GroupUpdated():
return groupUpdated(_that);case BridgeEventDto_ContactAdded():
return contactAdded(_that);case BridgeEventDto_NodeStatusChanged():
return nodeStatusChanged(_that);case BridgeEventDto_ErrorOccurred():
return errorOccurred(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( BridgeEventDto_TransferUpdated value)?  transferUpdated,TResult? Function( BridgeEventDto_GroupUpdated value)?  groupUpdated,TResult? Function( BridgeEventDto_ContactAdded value)?  contactAdded,TResult? Function( BridgeEventDto_NodeStatusChanged value)?  nodeStatusChanged,TResult? Function( BridgeEventDto_ErrorOccurred value)?  errorOccurred,}){
final _that = this;
switch (_that) {
case BridgeEventDto_TransferUpdated() when transferUpdated != null:
return transferUpdated(_that);case BridgeEventDto_GroupUpdated() when groupUpdated != null:
return groupUpdated(_that);case BridgeEventDto_ContactAdded() when contactAdded != null:
return contactAdded(_that);case BridgeEventDto_NodeStatusChanged() when nodeStatusChanged != null:
return nodeStatusChanged(_that);case BridgeEventDto_ErrorOccurred() when errorOccurred != null:
return errorOccurred(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( TransferItemDto field0)?  transferUpdated,TResult Function( GroupDto field0)?  groupUpdated,TResult Function( ContactDto field0)?  contactAdded,TResult Function( bool online,  int activeSeeders)?  nodeStatusChanged,TResult Function( String message)?  errorOccurred,required TResult orElse(),}) {final _that = this;
switch (_that) {
case BridgeEventDto_TransferUpdated() when transferUpdated != null:
return transferUpdated(_that.field0);case BridgeEventDto_GroupUpdated() when groupUpdated != null:
return groupUpdated(_that.field0);case BridgeEventDto_ContactAdded() when contactAdded != null:
return contactAdded(_that.field0);case BridgeEventDto_NodeStatusChanged() when nodeStatusChanged != null:
return nodeStatusChanged(_that.online,_that.activeSeeders);case BridgeEventDto_ErrorOccurred() when errorOccurred != null:
return errorOccurred(_that.message);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( TransferItemDto field0)  transferUpdated,required TResult Function( GroupDto field0)  groupUpdated,required TResult Function( ContactDto field0)  contactAdded,required TResult Function( bool online,  int activeSeeders)  nodeStatusChanged,required TResult Function( String message)  errorOccurred,}) {final _that = this;
switch (_that) {
case BridgeEventDto_TransferUpdated():
return transferUpdated(_that.field0);case BridgeEventDto_GroupUpdated():
return groupUpdated(_that.field0);case BridgeEventDto_ContactAdded():
return contactAdded(_that.field0);case BridgeEventDto_NodeStatusChanged():
return nodeStatusChanged(_that.online,_that.activeSeeders);case BridgeEventDto_ErrorOccurred():
return errorOccurred(_that.message);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( TransferItemDto field0)?  transferUpdated,TResult? Function( GroupDto field0)?  groupUpdated,TResult? Function( ContactDto field0)?  contactAdded,TResult? Function( bool online,  int activeSeeders)?  nodeStatusChanged,TResult? Function( String message)?  errorOccurred,}) {final _that = this;
switch (_that) {
case BridgeEventDto_TransferUpdated() when transferUpdated != null:
return transferUpdated(_that.field0);case BridgeEventDto_GroupUpdated() when groupUpdated != null:
return groupUpdated(_that.field0);case BridgeEventDto_ContactAdded() when contactAdded != null:
return contactAdded(_that.field0);case BridgeEventDto_NodeStatusChanged() when nodeStatusChanged != null:
return nodeStatusChanged(_that.online,_that.activeSeeders);case BridgeEventDto_ErrorOccurred() when errorOccurred != null:
return errorOccurred(_that.message);case _:
  return null;

}
}

}

/// @nodoc


class BridgeEventDto_TransferUpdated extends BridgeEventDto {
  const BridgeEventDto_TransferUpdated(this.field0): super._();
  

 final  TransferItemDto field0;

/// Create a copy of BridgeEventDto
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$BridgeEventDto_TransferUpdatedCopyWith<BridgeEventDto_TransferUpdated> get copyWith => _$BridgeEventDto_TransferUpdatedCopyWithImpl<BridgeEventDto_TransferUpdated>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is BridgeEventDto_TransferUpdated&&(identical(other.field0, field0) || other.field0 == field0));
}


@override
int get hashCode {
    return Object.hash(runtimeType,field0);
}

@override
String toString() {
    return 'BridgeEventDto.transferUpdated(field0: $field0)';
}


}

/// @nodoc
abstract mixin class $BridgeEventDto_TransferUpdatedCopyWith<$Res> implements $BridgeEventDtoCopyWith<$Res> {
  factory $BridgeEventDto_TransferUpdatedCopyWith(BridgeEventDto_TransferUpdated value, $Res Function(BridgeEventDto_TransferUpdated) _then) = _$BridgeEventDto_TransferUpdatedCopyWithImpl;
@useResult
$Res call({
 TransferItemDto field0
});




}
/// @nodoc
class _$BridgeEventDto_TransferUpdatedCopyWithImpl<$Res>
    implements $BridgeEventDto_TransferUpdatedCopyWith<$Res> {
  _$BridgeEventDto_TransferUpdatedCopyWithImpl(this._self, this._then);

  final BridgeEventDto_TransferUpdated _self;
  final $Res Function(BridgeEventDto_TransferUpdated) _then;

/// Create a copy of BridgeEventDto
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? field0 = null,}) {
  return _then(BridgeEventDto_TransferUpdated(
null == field0 ? _self.field0 : field0 // ignore: cast_nullable_to_non_nullable
as TransferItemDto,
  ));
}


}

/// @nodoc


class BridgeEventDto_GroupUpdated extends BridgeEventDto {
  const BridgeEventDto_GroupUpdated(this.field0): super._();
  

 final  GroupDto field0;

/// Create a copy of BridgeEventDto
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$BridgeEventDto_GroupUpdatedCopyWith<BridgeEventDto_GroupUpdated> get copyWith => _$BridgeEventDto_GroupUpdatedCopyWithImpl<BridgeEventDto_GroupUpdated>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is BridgeEventDto_GroupUpdated&&(identical(other.field0, field0) || other.field0 == field0));
}


@override
int get hashCode {
    return Object.hash(runtimeType,field0);
}

@override
String toString() {
    return 'BridgeEventDto.groupUpdated(field0: $field0)';
}


}

/// @nodoc
abstract mixin class $BridgeEventDto_GroupUpdatedCopyWith<$Res> implements $BridgeEventDtoCopyWith<$Res> {
  factory $BridgeEventDto_GroupUpdatedCopyWith(BridgeEventDto_GroupUpdated value, $Res Function(BridgeEventDto_GroupUpdated) _then) = _$BridgeEventDto_GroupUpdatedCopyWithImpl;
@useResult
$Res call({
 GroupDto field0
});




}
/// @nodoc
class _$BridgeEventDto_GroupUpdatedCopyWithImpl<$Res>
    implements $BridgeEventDto_GroupUpdatedCopyWith<$Res> {
  _$BridgeEventDto_GroupUpdatedCopyWithImpl(this._self, this._then);

  final BridgeEventDto_GroupUpdated _self;
  final $Res Function(BridgeEventDto_GroupUpdated) _then;

/// Create a copy of BridgeEventDto
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? field0 = null,}) {
  return _then(BridgeEventDto_GroupUpdated(
null == field0 ? _self.field0 : field0 // ignore: cast_nullable_to_non_nullable
as GroupDto,
  ));
}


}

/// @nodoc


class BridgeEventDto_ContactAdded extends BridgeEventDto {
  const BridgeEventDto_ContactAdded(this.field0): super._();
  

 final  ContactDto field0;

/// Create a copy of BridgeEventDto
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$BridgeEventDto_ContactAddedCopyWith<BridgeEventDto_ContactAdded> get copyWith => _$BridgeEventDto_ContactAddedCopyWithImpl<BridgeEventDto_ContactAdded>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is BridgeEventDto_ContactAdded&&(identical(other.field0, field0) || other.field0 == field0));
}


@override
int get hashCode {
    return Object.hash(runtimeType,field0);
}

@override
String toString() {
    return 'BridgeEventDto.contactAdded(field0: $field0)';
}


}

/// @nodoc
abstract mixin class $BridgeEventDto_ContactAddedCopyWith<$Res> implements $BridgeEventDtoCopyWith<$Res> {
  factory $BridgeEventDto_ContactAddedCopyWith(BridgeEventDto_ContactAdded value, $Res Function(BridgeEventDto_ContactAdded) _then) = _$BridgeEventDto_ContactAddedCopyWithImpl;
@useResult
$Res call({
 ContactDto field0
});




}
/// @nodoc
class _$BridgeEventDto_ContactAddedCopyWithImpl<$Res>
    implements $BridgeEventDto_ContactAddedCopyWith<$Res> {
  _$BridgeEventDto_ContactAddedCopyWithImpl(this._self, this._then);

  final BridgeEventDto_ContactAdded _self;
  final $Res Function(BridgeEventDto_ContactAdded) _then;

/// Create a copy of BridgeEventDto
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? field0 = null,}) {
  return _then(BridgeEventDto_ContactAdded(
null == field0 ? _self.field0 : field0 // ignore: cast_nullable_to_non_nullable
as ContactDto,
  ));
}


}

/// @nodoc


class BridgeEventDto_NodeStatusChanged extends BridgeEventDto {
  const BridgeEventDto_NodeStatusChanged({required this.online, required this.activeSeeders}): super._();
  

 final  bool online;
 final  int activeSeeders;

/// Create a copy of BridgeEventDto
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$BridgeEventDto_NodeStatusChangedCopyWith<BridgeEventDto_NodeStatusChanged> get copyWith => _$BridgeEventDto_NodeStatusChangedCopyWithImpl<BridgeEventDto_NodeStatusChanged>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is BridgeEventDto_NodeStatusChanged&&(identical(other.online, online) || other.online == online)&&(identical(other.activeSeeders, activeSeeders) || other.activeSeeders == activeSeeders));
}


@override
int get hashCode {
    return Object.hash(runtimeType,online,activeSeeders);
}

@override
String toString() {
    return 'BridgeEventDto.nodeStatusChanged(online: $online, activeSeeders: $activeSeeders)';
}


}

/// @nodoc
abstract mixin class $BridgeEventDto_NodeStatusChangedCopyWith<$Res> implements $BridgeEventDtoCopyWith<$Res> {
  factory $BridgeEventDto_NodeStatusChangedCopyWith(BridgeEventDto_NodeStatusChanged value, $Res Function(BridgeEventDto_NodeStatusChanged) _then) = _$BridgeEventDto_NodeStatusChangedCopyWithImpl;
@useResult
$Res call({
 bool online, int activeSeeders
});




}
/// @nodoc
class _$BridgeEventDto_NodeStatusChangedCopyWithImpl<$Res>
    implements $BridgeEventDto_NodeStatusChangedCopyWith<$Res> {
  _$BridgeEventDto_NodeStatusChangedCopyWithImpl(this._self, this._then);

  final BridgeEventDto_NodeStatusChanged _self;
  final $Res Function(BridgeEventDto_NodeStatusChanged) _then;

/// Create a copy of BridgeEventDto
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? online = null,Object? activeSeeders = null,}) {
  return _then(BridgeEventDto_NodeStatusChanged(
online: null == online ? _self.online : online // ignore: cast_nullable_to_non_nullable
as bool,activeSeeders: null == activeSeeders ? _self.activeSeeders : activeSeeders // ignore: cast_nullable_to_non_nullable
as int,
  ));
}


}

/// @nodoc


class BridgeEventDto_ErrorOccurred extends BridgeEventDto {
  const BridgeEventDto_ErrorOccurred({required this.message}): super._();
  

 final  String message;

/// Create a copy of BridgeEventDto
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$BridgeEventDto_ErrorOccurredCopyWith<BridgeEventDto_ErrorOccurred> get copyWith => _$BridgeEventDto_ErrorOccurredCopyWithImpl<BridgeEventDto_ErrorOccurred>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is BridgeEventDto_ErrorOccurred&&(identical(other.message, message) || other.message == message));
}


@override
int get hashCode {
    return Object.hash(runtimeType,message);
}

@override
String toString() {
    return 'BridgeEventDto.errorOccurred(message: $message)';
}


}

/// @nodoc
abstract mixin class $BridgeEventDto_ErrorOccurredCopyWith<$Res> implements $BridgeEventDtoCopyWith<$Res> {
  factory $BridgeEventDto_ErrorOccurredCopyWith(BridgeEventDto_ErrorOccurred value, $Res Function(BridgeEventDto_ErrorOccurred) _then) = _$BridgeEventDto_ErrorOccurredCopyWithImpl;
@useResult
$Res call({
 String message
});




}
/// @nodoc
class _$BridgeEventDto_ErrorOccurredCopyWithImpl<$Res>
    implements $BridgeEventDto_ErrorOccurredCopyWith<$Res> {
  _$BridgeEventDto_ErrorOccurredCopyWithImpl(this._self, this._then);

  final BridgeEventDto_ErrorOccurred _self;
  final $Res Function(BridgeEventDto_ErrorOccurred) _then;

/// Create a copy of BridgeEventDto
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? message = null,}) {
  return _then(BridgeEventDto_ErrorOccurred(
message: null == message ? _self.message : message // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

// dart format on
