import 'package:go_router/go_router.dart';
import 'package:hiddify/core/localization/translations.dart';
import 'package:hiddify/core/model/constants.dart';
import 'package:hooks_riverpod/hooks_riverpod.dart';
import 'package:material_ui/material_ui.dart';

class ConfirmationDialog extends HookConsumerWidget {
  const ConfirmationDialog({
    super.key,
    required this.title,
    required this.message,
    this.icon,
    this.positiveBtnTxt,
    this.details,
  });
  final String title;
  final String message;
  final IconData? icon;
  final String? positiveBtnTxt;
  final Widget? details;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final t = ref.watch(translationsProvider).requireValue;
    return AlertDialog(
      icon: icon != null ? Icon(icon) : null,
      title: Text(title),
      scrollable: details != null,
      content: ConstrainedBox(
        constraints: AlertDialogConst.boxConstraints,
        child: details == null
            ? Text(message)
            : Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [Text(message), const SizedBox(height: 16), details!],
              ),
      ),
      actions: [
        TextButton(onPressed: () => context.pop(false), child: Text(t.common.cancel)),
        TextButton(onPressed: () => context.pop(true), child: Text(positiveBtnTxt ?? t.common.ok)),
      ],
    );
  }
}
